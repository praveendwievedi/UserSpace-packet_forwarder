#!/usr/bin/env bash
# End-to-end demo: h1 (10.0.1.100) -- [pktfwd router] -- h2 (10.0.2.100)
# Needs root + iproute2. The router namespace gets NO kernel IPs on purpose,
# so every ARP/ICMP reply you see comes from pktfwd, not the Linux stack.
set -euo pipefail
cd "$(dirname "$0")/.."
BIN=./pktfwd
[ -x "$BIN" ] || make pktfwd

cleanup() {
  [ -n "${FWD:-}" ] && kill -INT "$FWD" 2>/dev/null && wait "$FWD" 2>/dev/null || true
  for n in h1 h2 r; do ip netns del "$n" 2>/dev/null || true; done
}
trap cleanup EXIT
cleanup 2>/dev/null || true

for n in h1 h2 r; do ip netns add "$n"; ip -n "$n" link set lo up; done
ip link add h1 netns h1 type veth peer name r1 netns r
ip link add h2 netns h2 type veth peer name r2 netns r
for n in h1 h2 r; do ip netns exec "$n" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 2>/dev/null || true; done

ip -n h1 addr add 10.0.1.100/24 dev h1; ip -n h1 link set h1 up; ip -n h1 route add default via 10.0.1.1
ip -n h2 addr add 10.0.2.100/24 dev h2; ip -n h2 link set h2 up; ip -n h2 route add default via 10.0.2.1
ip -n r link set r1 up; ip -n r link set r2 up   # deliberately no IP addresses
ip -n r link set r2 mtu 1400                     # pktfwd reads port MTU at startup

ip netns exec r "$BIN" -i r1=10.0.1.1/24 -i r2=10.0.2.1/24 &
FWD=$!
sleep 0.5

echo "== ping router (ICMP echo answered by pktfwd)"
ip netns exec h1 ping -c 2 -W 1 10.0.1.1
echo "== ping h2 through the router (forward + ARP resolve + TTL--)"
ip netns exec h1 ping -c 3 -W 1 10.0.2.100
echo "== TTL=1 (expect 'Time to live exceeded' from 10.0.1.1)"
ip netns exec h1 ping -c 1 -W 1 -t 1 10.0.2.100 || true
echo "== no route in router FIB (expect Destination Net Unreachable from 10.0.1.1)"
ip netns exec h1 ping -c 1 -W 1 192.0.2.1 || true
echo "== DF + 1500-byte packet toward the 1400-MTU port (expect Frag needed, mtu = 1400)"
ip netns exec h1 ping -c 1 -W 1 -M do -s 1472 10.0.2.100 || true
