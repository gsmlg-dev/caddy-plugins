#!/bin/sh
# Run only inside a newly created Linux user and network namespace.
set -eu
cd "$(dirname "$0")/../.."
mdns_test_dir=$(mktemp -d)
trap 'rm -rf "$mdns_test_dir"' EXIT HUP INT TERM
go test -mod=readonly -race -c -o "$mdns_test_dir/mdns.test" ./vpn/mdns
unshare -Urn sh -eu -c '
    ip link set lo up
    unshare -n sleep 300 &
    mdns_peer0_pid=$!
    unshare -n sleep 300 &
    mdns_peer1_pid=$!
    trap "kill $mdns_peer0_pid $mdns_peer1_pid 2>/dev/null || true; wait $mdns_peer0_pid $mdns_peer1_pid 2>/dev/null || true" EXIT HUP INT TERM
    for mdns_peer_pid in "$mdns_peer0_pid" "$mdns_peer1_pid"; do
        while [ "$(readlink "/proc/$mdns_peer_pid/ns/net")" = "$(readlink /proc/self/ns/net)" ]; do
            sleep 0.01
        done
    done
    ip link add lan0 type veth peer name peer0
    ip link add lan1 type veth peer name peer1
    ip link set peer0 netns "$mdns_peer0_pid"
    ip link set peer1 netns "$mdns_peer1_pid"
    ip tuntap add dev vpn0 mode tun
    ip tuntap add dev vpn1 mode tun
    for interface in lan0 lan1 vpn0 vpn1; do
        ip link set "$interface" up
    done
    ip address add 192.0.2.1/24 dev lan0
    ip address add 198.51.100.1/24 dev lan1
    ip -6 address add fe80::1/64 dev lan0 nodad
    ip -6 address add fe80::3/64 dev lan1 nodad
    nsenter -t "$mdns_peer0_pid" -n ip link set lo up
    nsenter -t "$mdns_peer0_pid" -n ip link set peer0 up
    nsenter -t "$mdns_peer0_pid" -n ip address add 192.0.2.2/24 dev peer0
    nsenter -t "$mdns_peer0_pid" -n ip -6 address add fe80::2/64 dev peer0 nodad
    nsenter -t "$mdns_peer1_pid" -n ip link set lo up
    nsenter -t "$mdns_peer1_pid" -n ip link set peer1 up
    nsenter -t "$mdns_peer1_pid" -n ip address add 198.51.100.2/24 dev peer1
    nsenter -t "$mdns_peer1_pid" -n ip -6 address add fe80::4/64 dev peer1 nodad
    VPN_MDNS_NETWORK_TEST=1 \
    VPN_MDNS_PEER0_NS="/proc/$mdns_peer0_pid/ns/net" \
    VPN_MDNS_PEER1_NS="/proc/$mdns_peer1_pid/ns/net" \
        "$1" -test.run "^TestNetwork" -test.v -test.timeout 30s
' sh "$mdns_test_dir/mdns.test"
