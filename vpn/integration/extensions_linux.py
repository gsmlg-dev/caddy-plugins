#!/usr/bin/env python3
"""Exercise Linux TUNs, real DHCP and two independent multicast LANs.

Run from the repository root with built binaries. Every network operation runs
inside a new, disconnected user/network namespace. Requires Python 3.12+.
"""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request


def run(*args):
    return subprocess.check_output(args, text=True, timeout=10).strip()


def until(condition, description, seconds=6):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = condition()
        if result:
            return result
        time.sleep(.025)
    raise RuntimeError(f"Timed out waiting for {description}")


def stop(process):
    if process.poll() is None:
        process.send_signal(signal.SIGINT)
        try:
            process.wait(8)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise


def spawn(*args):
    proc = subprocess.Popen(args, stdout=log, stderr=log)
    stack.callback(stop, proc)
    return proc


def namespace(dev, peer, local, remote):
    proc = spawn("unshare", "--net", "sleep", "300")
    target = f"/proc/{proc.pid}/ns/net"
    until(lambda: os.readlink(target) != os.readlink("/proc/self/ns/net"), "network namespace")
    enter = ["nsenter", "--net", "--target", str(proc.pid)]
    run("ip", "link", "add", dev, "type", "veth", "peer", "name", peer)
    run("ip", "link", "set", peer, "netns", str(proc.pid))
    run(*enter, "ip", "link", "set", "lo", "up")
    for ns, interface, address in [([], dev, local), (enter, peer, remote)]:
        run(*ns, "ip", "address", "add", address, "dev", interface)
        run(*ns, "ip", "link", "set", interface, "up")
    return enter


def lan(ns, name, prefix):
    # The veth peer is a host on its own LAN, never the reflector itself.
    run(*ns, "ip", "link", "add", name, "type", "veth", "peer", "name", "host")
    host = spawn("unshare", "--net", "sleep", "300")
    target = f"/proc/{host.pid}/ns/net"
    until(lambda: os.readlink(target) != os.readlink("/proc/self/ns/net"), "LAN namespace")
    run(*ns, "ip", "link", "set", "host", "netns", str(host.pid))
    for enter, interface, n in [(ns, name, 1), (["nsenter", "--net", "--target", str(host.pid)], "host", 2)]:
        run(*enter, "ip", "address", "add", f"192.168.{prefix}.{n}/24", "dev", interface)
        run(*enter, "ip", "address", "add", f"fd{prefix}::{n}/64", "dev", interface, "nodad")
        run(*enter, "ip", "-6", "address", "add", f"fe80::{n}/64", "dev", interface, "nodad")
        run(*enter, "ip", "link", "set", interface, "up")
    run(*enter, "ip", "route", "add", "10.78.0.0/24", "via", f"192.168.{prefix}.1")
    with open("/proc/self/ns/net", "rb") as original, open(target, "rb") as remote:
        os.setns(remote.fileno())
        try:
            if prefix == 11:
                for port in (22, 23):
                    stack.enter_context(socket.create_server(("192.168.11.2", port)))
            index = socket.if_nametoindex("host")
            v4 = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            v6 = stack.enter_context(socket.socket(socket.AF_INET6, socket.SOCK_DGRAM))
            v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            v4.bind(("", 5353))
            v6.bind(("::", 5353))
            group = socket.inet_aton("224.0.0.251")
            addr = socket.inet_aton(f"192.168.{prefix}.2")
            v4.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, group + addr)
            v4.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, addr)
            v4.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
            v4.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 255)
            v4.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
            group = socket.inet_pton(socket.AF_INET6, "ff02::fb")
            v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, group + struct.pack("I", index))
            v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, index)
            v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
            v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 255)
            v6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_LOOP, 0)
            return [(v4, ("224.0.0.251", 5353)), (v6, ("ff02::fb", 5353, 0, index))]
        finally:
            os.setns(original.fileno())


def start_avahi(ns):
    # Keep the daemon's PID file and local socket separate from the host.
    proc = spawn(*ns, "unshare", "--mount", "--propagation", "private", "sh", "-eu", "-c", """
        mount -t tmpfs tmpfs /run/avahi-daemon
        cat >/run/avahi-daemon/test.conf <<'AVAHI'
[server]
use-ipv4=yes
use-ipv6=yes
enable-dbus=no
allow-interfaces=clientlan
[publish]
disable-publishing=yes
AVAHI
        exec avahi-daemon --no-rlimits --no-proc-title -f /run/avahi-daemon/test.conf
    """)
    def ready():
        if proc.poll() is not None:
            raise RuntimeError("isolated Avahi daemon exited")
        return all(":14E9 " in Path(f"/proc/{proc.pid}/net/{table}").read_text()
                   for table in ("udp", "udp6"))
    until(ready, "Avahi UDP 5353 listeners on both families")
    return proc


def name(s):
    return b"".join(bytes([len(part)]) + part.encode() for part in s.split(".")) + b"\0"


def record(owner, kind, ttl, payload):
    return name(owner) + struct.pack("!HHIH", kind, 1, ttl, len(payload)) + payload


def discover(left, right, tag):
    service = "_ssh._tcp.local"
    denied = "_ipp._tcp.local"
    instance, target = f"{tag}.{service}", f"{tag}-host.local"
    ptr = name(service) + struct.pack("!HH", 12, 1)
    msg = (struct.pack("!6H", 0, 0, 3, 0, 0, 0) + ptr + name(denied) + struct.pack("!HH", 12, 1)
           + name(instance) + struct.pack("!HH", 33, 1))
    left[0].sendto(msg, left[1])
    data, _ = right[0].recvfrom(9500)
    assert b"_ssh" in data and b"_ipp" not in data, data
    subnet = 22 if tag.startswith("s") else 11
    ipv4 = socket.inet_aton(f"192.168.{subnet}.2")
    ipv6 = socket.inet_pton(socket.AF_INET6, f"fd{subnet}::2")
    for ttl in (120, 0):
        answer = (struct.pack("!6H", 0, 0x8400, 0, 2, 0, 4)
                  + record(service, 12, ttl, name(instance))
                  + record(denied, 12, ttl, name("hidden." + denied))
                  + record(instance, 33, ttl, struct.pack("!3H", 0, 0, 22) + name(target))
                  + record(instance, 16, ttl, b"\x03a=b")
                  + record(target, 1, ttl, ipv4) + record(target, 28, ttl, ipv6))
        right[0].sendto(answer, right[1])
        data, _ = left[0].recvfrom(9500)
        assert tag.encode() in data and b"hidden" not in data and b"_ipp" not in data, data
        assert b"a=b" in data and b"-host" in data and struct.unpack("!6H", data[:12])[3:] == (1, 0, 4)
        assert ipv4 in data and ipv6 in data
        if ttl:
            lookup = (struct.pack("!6H", 0, 0, 2, 0, 0, 0)
                      + name(target) + struct.pack("!HH", 28, 1)
                      + name("hidden.local") + struct.pack("!HH", 28, 1))
            left[0].sendto(lookup, left[1])
            data, _ = right[0].recvfrom(9500)
            assert target.split(".")[0].encode() in data and b"hidden" not in data, data
            right[0].sendto(struct.pack("!6H", 0, 0x8400, 0, 1, 0, 0)
                            + record(target, 28, ttl, ipv6), right[1])
            data, _ = left[0].recvfrom(9500)
            assert ipv6 in data, data
    # A QU response returns only to the host that asked this question.
    query = struct.pack("!6H", 0, 0, 1, 0, 0, 0) + name(instance) + struct.pack("!HH", 16, 0x8001)
    left[0].sendto(query, left[1])
    data, sender = right[0].recvfrom(9500)
    assert tag.encode() in data, data
    answer = struct.pack("!6H", 0, 0x8400, 0, 1, 0, 0) + record(instance, 16, 120, b"\x02qu")
    right[0].sendto(answer, sender)
    data, _ = left[0].recvfrom(9500)
    assert b"\x02qu" in data, data


def events():
    if not Path("events").exists():
        return []
    return [line.split() for line in Path("events").read_text().splitlines()]


def check_events(base, event, proc):
    def check():
        if proc and proc.poll() is not None:
            raise RuntimeError("client exited during association")
        lines = [row for row in events()[base:] if row[0] == event]
        return lines if len(lines) == 2 else None
    rows = until(check, event)
    assert {row[1] for row in rows} == {"client", "server"}, rows
    assert rows[0][2:5] == rows[1][2:5], rows
    return rows[0][2:5]


def request(path, config=None):
    req = urllib.request.Request("http://127.0.0.1:2019/" + path,
                                 data=json.dumps(config).encode() if config else None,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=4) as response:
        return response.status == 200


def check_lan_dns(client):
    # Only this lookup process sees the private resolver and NSS configuration.
    # Bypass any host nscd socket as well as systemd-resolved.
    assert "dev physical" in run(*client, "ip", "route", "get", "10.80.0.1")
    address = run(*client, "unshare", "--mount", "--propagation", "private", "sh", "-eu", "-c", """
        mount --bind resolv.conf /etc/resolv.conf
        mount --bind nsswitch.conf /etc/nsswitch.conf
        if [ -d /run/nscd ]; then mount -t tmpfs tmpfs /run/nscd; fi
        exec "$1" -c 'import socket; print(socket.gethostbyname("lan.test"))'
    """, "sh", sys.executable)
    assert address == "192.0.2.5", address


def exercise():
    run("ip", "link", "set", "lo", "up")
    dhcp = namespace("relay", "dhcps", "10.79.0.2/30", "10.79.0.1/30")
    client = namespace("outer", "physical", "10.80.0.1/30", "10.80.0.2/30")
    other = namespace("outer2", "physical2", "10.81.0.1/30", "10.81.0.2/30")
    run(*other, "ip", "route", "add", "10.80.0.1/32", "via", "10.81.0.1")
    run(*dhcp, "ip", "route", "add", "10.78.0.0/24", "via", "10.79.0.2")
    Path("/proc/sys/net/ipv4/ip_forward").write_text("1")
    Path("resolv.conf").write_text("nameserver 10.80.0.1\noptions attempts:1 timeout:1\n")
    Path("nsswitch.conf").write_text("hosts: dns\n")
    spawn(dnsmasq, "--no-daemon", "--conf-file=/dev/null", "--user=root", "--no-resolv", "--no-hosts",
          "--address=/lan.test/192.0.2.5", "--listen-address=10.80.0.1", "--bind-interfaces", "--pid-file=")
    check_lan_dns(client)

    def start_dhcp(first):
        extra = f"192.0.{first}.0/24"
        return spawn(*dhcp, dnsmasq, "--no-daemon", "--conf-file=/dev/null", "--user=root", "--port=0", "--interface=dhcps",
                     "--bind-interfaces", f"--dhcp-range=10.78.0.{first},10.78.0.{first+9},255.255.255.0,120s",
                     "--dhcp-option=58,2", "--dhcp-option=59,4", "--dhcp-option=6,192.168.11.53",
                     f"--dhcp-option=121,10.78.0.0/24,10.78.0.1,{extra},10.78.0.1,0.0.0.0/0,10.78.0.1",
                     "--dhcp-leasefile=" + str(Path(f"leases-{first}").absolute()),
                     "--pid-file=", "--log-dhcp", "--no-ping")
    pool = start_dhcp(10)
    server_lan, client_lan = lan([], "serverlan", 11), lan(client, "clientlan", 22)
    avahi = start_avahi(client) if with_avahi else None
    for sock, _ in server_lan + client_lan:
        sock.settimeout(3)
    run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
        "-nodes", "-keyout", "key.pem", "-out", "cert.pem", "-days", "1", "-subj", "/CN=vpn.test",
        "-addext", "subjectAltName=DNS:vpn.test", "-addext", "basicConstraints=critical,CA:FALSE")
    cert, key = map(lambda p: str(Path(p).absolute()), ["cert.pem", "key.pem"])
    # Keep the host resolver completely out of this network namespace test.
    # Capture per-link resolver changes from explicit identity DNS only.
    resolver = Path("resolvectl").absolute()
    resolver.write_text('#!/bin/sh\necho "$@" >> "' + str(Path("resolver.log").absolute()) + '"\n')
    resolver.chmod(0o700)
    Path("resolver.log").touch()
    os.environ["PATH"] = str(resolver.parent) + os.pathsep + os.environ["PATH"]
    script = Path("session").absolute()
    script.write_text('#!/bin/sh\n[ -z "$VPN_TEST_TOKEN" ] || exit 1\n'
                      'echo "$VPN_EVENT $VPN_ROLE $VPN_SESSION_ID $VPN_PROTOCOL $VPN_CLIENT_IP $VPN_INTERFACE $VPN_DISCONNECT_REASON" >> "' + str(Path("events").absolute()) + '"\n')
    script.chmod(0o700)
    hooks = {"on_connect": str(script), "on_disconnect": str(script)}
    discovery = {"ipv4": True, "ipv6": True, "services": ["_ssh._tcp"]}
    identity = dict(hooks, token="{env.VPN_TEST_TOKEN}", modes=["ip"], allowed_cidrs=["10.78.0.1/32"],
                    device=dict(name="vpn0", addresses=["10.78.0.1/32"], configure=True),
                    dhcp=dict(server="10.79.0.1", relay_address="10.78.0.1", subnet="10.78.0.0/24",
                              allowed_routes=["10.78.0.0/24", "192.0.0.0/16"], allowed_dns=["192.168.11.53"]),
                    mdns=dict(discovery, interfaces=["vpn0", "serverlan"]))
    second = dict(token="{env.VPN_SECOND_TOKEN}", modes=["ip"], allowed_cidrs=["192.168.11.2/32"], allowed_ports=[22],
                  routes=["192.168.11.0/24"], device=dict(name="vpn1", addresses=["10.78.0.2/32"], configure=True),
                  dhcp=dict(identity["dhcp"], relay_address="10.78.0.2"),
                  mdns=dict(discovery, interfaces=["vpn1", "serverlan"]))
    server = dict(server_names=["vpn.test"], certificate_file=cert, key_file=key, identities={"test": identity, "other": second})
    http = dict(listen=["10.80.0.1:8443"], protocols=["h1", "h2", "h3"], automatic_https={"disable": True},
                tls_connection_policies=[{}], packet_conn_wrappers=[{"wrapper": "vpn", "server": "gateway"}],
                routes=[{"handle": [{"handler": "vpn", "server": "gateway"}]}])
    config = dict(admin=dict(listen="127.0.0.1:2019"),
                  apps=dict(tls=dict(certificates=dict(load_files=[dict(certificate=cert, key=key)])),
                            vpn=dict(servers={"gateway": server}), http=dict(servers={"shared": http})))
    Path("caddy.json").write_text(json.dumps(config))
    gateway = spawn(caddy, "run", "--config", "caddy.json")
    until(lambda: "vpn0" in run("ip", "link"), "persistent gateway TUN")
    original = json.loads(run("ip", "-j", "link", "show", "vpn0"))[0]["ifindex"]
    assert not events()
    for number, binary in enumerate(clients):
        for profile in ["quic", "h3", "h2", "fallback"]:
            remote = dict(hooks, address="10.80.0.1:8443", server_name="vpn.test", token_env="VPN_TEST_TOKEN",
                          ca_file=cert, protocols=[profile], mdns=dict(discovery, interfaces=["tun0", "clientlan"]))
            if profile == "fallback":
                run(*client, "tc", "qdisc", "add", "dev", "physical", "clsact")
                run(*client, "tc", "filter", "add", "dev", "physical", "egress", "protocol", "ip", "flower",
                    "ip_proto", "udp", "dst_port", "8443", "action", "drop")
                remote.update(protocols=["quic", "h3", "h2"], dial_timeout_ms=800)
            Path("client.json").write_text(json.dumps(dict(outbounds={"edge": remote}, default_outbound="edge",
                                                          tun=dict(name="tun0", configure=True))))
            start = len(events())
            print(f"Testing {Path(binary).name} {profile}", flush=True)
            proc = spawn(*client, binary, "--config", "client.json", "run")
            connected = check_events(start, "connect", proc)
            session, protocol, ip = connected
            assert protocol == ("h2" if profile == "fallback" else profile), connected
            assert ip.startswith("10.78.0.") and ip + "/32" in run(*client, "ip", "-4", "address", "show", "tun0")
            assert "dev vpn0" in run("ip", "route", "show", "exact", ip + "/32")
            check_lan_dns(client)
            run(*client, "ping", "-n", "-c", "1", "-W", "2", "10.78.0.1")
            if profile == "h2" or (legacy and profile in ("quic", "h3")):
                # Exercise a simultaneous peer with no mDNS offer. The route
                # is present but its port policy authorizes only SSH.
                peer = dict(address=remote["address"], server_name="vpn.test", token_env="VPN_SECOND_TOKEN",
                            ca_file=cert, protocols=[profile if legacy else "quic"])
                Path("other.json").write_text(json.dumps(dict(outbounds={"edge": peer}, default_outbound="edge",
                                                             tun=dict(name="tun1", configure=True))))
                other_proc = spawn(*other, legacy or binary, "--config", "other.json", "run")
                until(lambda: "192.168.11.0/24" in run(*other, "ip", "route"), "second client's routes")
                peer_ip = json.loads(run(*other, "ip", "-j", "-4", "addr", "show", "tun1"))[0]["addr_info"][0]["local"]
                assert peer_ip != ip and "dev vpn1" in run("ip", "route", "get", peer_ip)
                assert "dev vpn0" in run("ip", "route", "get", ip)
                connect = "import socket; socket.create_connection(('192.168.11.2', 22), timeout=2).close()"
                run(*other, sys.executable, "-c", connect)
                denied = subprocess.run([*other, sys.executable, "-c", connect.replace("22)", "23)")],
                                        stderr=subprocess.PIPE, timeout=4)
                assert denied.returncode and b"timed out" in denied.stderr, denied
                stop(other_proc)
                assert other_proc.returncode == 0
                assert "vpn1" in run("ip", "link")
                assert "dns tun1" not in Path("resolver.log").read_text(), "DHCP altered the second client's resolver"
            if profile == "quic":
                http["read_header_timeout"] = 5_000_000_000 if "read_header_timeout" not in http else 6_000_000_000
                assert request("load", config)
                run(*client, "ping", "-n", "-c", "1", "-W", "2", "10.78.0.1")
            for family, (left, right) in enumerate(zip(server_lan, client_lan)):
                discover(left, right, f"s{family}-{session[:6]}")
                discover(right, left, f"c{family}-{session[:6]}")
            if profile == "quic":
                # Change the external pool and revoke the current grant. The next
                # handshake must replace the address on the existing client TUN.
                index = json.loads(run(*client, "ip", "-j", "link", "show", "tun0"))[0]["ifindex"]
                old_routes = run(*client, "ip", "-4", "route", "show", "dev", "tun0")
                old_route = next(line.split()[0] for line in old_routes.splitlines() if line.startswith("192.0."))
                assert "10.78.0.0/24" in old_routes and "/1 " not in old_routes and "default" not in old_routes
                pool.terminate()
                pool.wait(timeout=4)
                pool = start_dhcp(30 + 10 * number)
                identity["max_flows"] = 200 + number
                identity["dns"] = [f"192.168.11.{60 + number}"]
                assert request("load", config)
                assert check_events(start, "disconnect", proc) == connected
                assert any(row[1] == "server" and row[-1] == "policy_revoked" for row in events()[start:])
                start += 4
                # Rust opens the replacement on demand. Trigger a new flow.
                subprocess.run([*client, "ping", "-n", "-c", "1", "-W", "1", "10.78.0.1"], stdout=log)
                connected = check_events(start, "connect", proc)
                assert connected[0] != session and connected[2] != ip, connected
                assert json.loads(run(*client, "ip", "-j", "link", "show", "tun0"))[0]["ifindex"] == index
                addresses = run(*client, "ip", "-4", "address", "show", "tun0")
                assert ip + "/32" not in addresses and connected[2] + "/32" in addresses, addresses
                assert not run("ip", "route", "show", "exact", ip + "/32")
                routes = run(*client, "ip", "-4", "route", "show", "dev", "tun0")
                resolver_log = Path("resolver.log").read_text()
                assert f"dns tun0 192.168.11.{60 + number}" in resolver_log, resolver_log
                assert "192.168.11.53" not in resolver_log, resolver_log
                assert old_route not in routes and f"192.0.{30 + 10 * number}.0/24" in routes, routes
                assert "10.78.0.0/24" in routes and "/1 " not in routes and "default" not in routes, routes
                run(*client, "ping", "-n", "-c", "1", "-W", "2", "10.78.0.1")
            stop(proc)
            assert proc.returncode == 0, proc.returncode
            assert check_events(start, "disconnect", None) == connected
            assert len(events()) == start + 4, events()[start:]
            assert "tun0" not in run(*client, "ip", "link")
            check_lan_dns(client)
            if identity.get("dns"):
                assert Path("resolver.log").read_text().splitlines()[-1] == "revert tun0"
            assert json.loads(run("ip", "-j", "link", "show", "vpn0"))[0]["ifindex"] == original
            until(lambda: "14E9" not in Path("/proc/net/udp").read_text().upper(), "mDNS release")
            if profile == "fallback":
                run(*client, "tc", "qdisc", "del", "dev", "physical", "clsact")
    if avahi:
        assert avahi.poll() is None, "Avahi exited during the test"
        stop(avahi)
        assert avahi.returncode == 0
        print("Verified IPv4 and IPv6 discovery alongside Avahi.")
    until(lambda: not run("ip", "route", "show", "dev", "vpn0"), "lease route release")
    stop(gateway)
    assert "vpn0" not in run("ip", "link") and "vpn1" not in run("ip", "link")
    assert "DHCPRELEASE" in Path("test.log").read_text()
    print("Verified both LANs, session events, lease ownership, return traffic, reload and cleanup.")


if __name__ == "__main__":
    with_avahi = os.getenv("VPN_TEST_AVAHI") == "1"
    if "VPN_TEST_ORIGINAL_NET" not in os.environ:
        os.environ["VPN_TEST_ORIGINAL_NET"] = os.readlink("/proc/self/ns/net")
        # Avahi drops privileges to its own account inside the user namespace.
        mapping = ["--map-auto"] if with_avahi else []
        os.execvp("unshare", ["unshare", "-Urn", *mapping, sys.executable, __file__])
    if os.environ["VPN_TEST_ORIGINAL_NET"] == os.readlink("/proc/self/ns/net") or run("ip", "-o", "link").count("\n"):
        sys.exit("Expected a fresh isolated network namespace")
    dnsmasq = os.getenv("VPN_DHCP_DNSMASQ") or shutil.which("dnsmasq")
    caddy = str(Path(os.getenv("VPN_CADDY_BINARY", "bin/caddy-vpn")).resolve(strict=True))
    legacy = os.getenv("VPN_TEST_LEGACY_CLIENT")
    if legacy:
        legacy = str(Path(legacy).resolve(strict=True))
    clients = [str(Path(path).resolve(strict=True)) for path in
               os.getenv("VPN_TEST_CLIENTS", "bin/caddy-vpn-client rust/target/debug/gsmlg-vpn").split()]
    with ExitStack() as stack:
        temp = stack.enter_context(tempfile.TemporaryDirectory())
        os.chdir(temp)
        log = stack.enter_context(open("test.log", "w"))
        os.environ.update(GODEBUG="http2xconnect=1", XDG_DATA_HOME=temp, XDG_CONFIG_HOME=temp,
                          VPN_TEST_TOKEN=secrets.token_hex(24), VPN_SECOND_TOKEN=secrets.token_hex(24), NO_PROXY="*", no_proxy="*")
        try:
            exercise()
        except Exception:
            output = Path("test.log").read_text()[-2400:]
            for var in ("VPN_TEST_TOKEN", "VPN_SECOND_TOKEN"):
                output = output.replace(os.environ[var], "[redacted]")
            print(output, file=sys.stderr)
            raise
