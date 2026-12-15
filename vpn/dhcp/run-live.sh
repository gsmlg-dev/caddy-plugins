#!/usr/bin/env bash
# Run only in newly created user/network namespaces. No host LAN is attached.
set -euo pipefail

if [[ ${1-} != --inside ]]; then
  task_dnsmasq=${VPN_DHCP_DNSMASQ:-$(command -v dnsmasq || true)}
  if [[ -z $task_dnsmasq || ! -x $task_dnsmasq ]]; then
    echo 'Set VPN_DHCP_DNSMASQ to an installed dnsmasq executable.' >&2
    exit 1
  fi
  task_root=$(cd "$(dirname "$0")/../.." && pwd)
  task_script="$task_root/vpn/dhcp/run-live.sh"
  task_temp=$(mktemp -d)
  trap 'rm -rf "$task_temp"' EXIT
  cd "$task_root"
  go test -mod=readonly -race -c -o "$task_temp/dhcp.test" ./vpn/dhcp
  unshare --user --map-root-user --net "$task_script" --inside "$task_temp" "$task_dnsmasq"
  exit
fi

task_temp=$2
task_dnsmasq=$3
task_server_pid=
task_dnsmasq_pid=
cleanup_dhcp_test() {
  if [[ -n $task_dnsmasq_pid ]]; then
    kill "$task_dnsmasq_pid" 2>/dev/null || true
    wait "$task_dnsmasq_pid" 2>/dev/null || true
  fi
  if [[ -n $task_server_pid ]]; then
    kill "$task_server_pid" 2>/dev/null || true
    wait "$task_server_pid" 2>/dev/null || true
  fi
}
trap cleanup_dhcp_test EXIT
unshare --net sleep 300 &
task_server_pid=$!
# Wait until unshare has replaced the inherited namespace.
for task_attempt in {1..100}; do
  if [[ $(readlink "/proc/$task_server_pid/ns/net") != $(readlink /proc/self/ns/net) ]]; then break; fi
  sleep 0.01
done
ip link set lo up
ip link add dhcpc type veth peer name dhcps
ip address add 10.79.0.2/30 dev dhcpc
ip link set dhcpc up
ip link set dhcps netns "$task_server_pid"
ip link add relay type dummy
ip address add 10.78.0.1/32 dev relay
ip link set relay up
nsenter --target "$task_server_pid" --net ip link set lo up
nsenter --target "$task_server_pid" --net ip address add 10.79.0.1/30 dev dhcps
nsenter --target "$task_server_pid" --net ip link set dhcps up
nsenter --target "$task_server_pid" --net ip route add 10.78.0.0/24 via 10.79.0.2
nsenter --target "$task_server_pid" --net "$task_dnsmasq" \
  --no-daemon --user=root --port=0 --interface=dhcps --bind-interfaces \
  --dhcp-range=10.78.0.10,10.78.0.20,255.255.255.0,120s \
  --dhcp-option=58,2 --dhcp-option=59,4 \
  --dhcp-option=6,192.168.50.53,8.8.8.8 \
  --dhcp-option=121,192.168.50.0/24,10.78.0.1,0.0.0.0/0,10.78.0.1 \
  --dhcp-leasefile="$task_temp/leases" --pid-file= --log-dhcp --no-ping \
  >"$task_temp/dnsmasq.log" 2>&1 &
task_dnsmasq_pid=$!
sleep 0.1
if ! VPN_DHCP_ISOLATED=1 "$task_temp/dhcp.test" -test.run '^TestExternalDNSMasqRelay$' -test.v -test.timeout 20s; then
  cat "$task_temp/dnsmasq.log" >&2
  exit 1
fi
# RELEASE is asynchronous at the server. Bound the observation wait.
for task_attempt in {1..100}; do
  if [[ $(grep -c DHCPRELEASE "$task_temp/dnsmasq.log" || true) -ge 2 ]]; then break; fi
  sleep 0.01
done
if [[ $(grep -c DHCPRELEASE "$task_temp/dnsmasq.log" || true) -lt 2 ]]; then
  cat "$task_temp/dnsmasq.log" >&2
  echo 'dnsmasq did not observe both DHCPRELEASE messages.' >&2
  exit 1
fi
echo 'dnsmasq verified acquisition, renewal, filtering, concurrent identities, and release.'
