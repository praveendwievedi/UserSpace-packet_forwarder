# Pktfwd — Userspace IPv4 Packet Forwarder

A software router in C++17: receives Ethernet frames on N ports, makes IPv4 forwarding decisions in userspace, and transmits them out the right port. Built as a learning vehicle for the data-plane of a router (parse → validate → lookup → rewrite → resolve → transmit).

## Status (Day 1 prototype)

| Capability | State |
|---|---|
| Ethernet + IPv4 parse and validation (version, IHL, total length, header checksum) | done |
| Martian filtering (RFC 1812 §5.3.7) | done |
| Longest-prefix match (binary trie), connected + static routes | done |
| TTL decrement with incremental checksum (RFC 1624) | done |
| ARP: reply for own IPs, learn (on-link only), request on miss, bounded pending queue | done |
| ICMP: echo reply, time exceeded, net unreachable, frag needed (PMTUD), error suppression rules | done |
| MTU check; DF packets get ICMP type 3/4 | done |
| AF_PACKET I/O shell (`poll`, skips `PACKET_OUTGOING`) | done |
| Verified end-to-end with real Linux hosts in network namespaces | done |
| Fragmentation, IP options, ARP timers/aging, retries | not yet |

## Architecture

```
 NIC/veth ──► io shell (main.cpp) ──► Forwarder::process(in_if, frame) ──► vector<Out{if, frame}> ──► send
                 AF_PACKET + poll        parse → validate → local? → TTL → LPM → MTU → rewrite → ARP resolve
```

The core (`forwarder.{hpp,cpp}`) is **pure**: bytes in, bytes out, no sockets or clocks. That is why it has 67 unit checks that need no privileges, and why the I/O layer can later be replaced by AF_XDP or DPDK without touching forwarding logic.

Files: `packet.hpp` (wire format, checksum), `lpm.hpp` (trie), `forwarder.*` (logic), `main.cpp` (I/O), `tests/`, `scripts/demo_netns.sh`.

## Build, test, run

```
make            # builds pktfwd and test_forwarder (ASan+UBSan)
make test       # 67 checks
make bench      # core-only micro-benchmark
sudo ./scripts/demo_netns.sh   # h1 -- pktfwd -- h2 in network namespaces (needs iproute2)
```

Manual: `sudo ./pktfwd -i r1=10.0.1.1/24 -i r2=10.0.2.1/24 -r 192.168.0.0/16,10.0.2.254,r2`.
Give the kernel **no** IP on those interfaces, otherwise the Linux stack also answers ARP and ping.

## Measured so far

- Core baseline: **7.3 Mpps / 136 ns per packet**, single thread, 50k-route table, ARP hit, `-O3`, in-memory (no I/O). ~6% of packets dropped as martians because destinations are random. This is a baseline, not a throughput claim: the design allocates per packet and the trie is unibit.
- Demo results: ping through router `ttl=63`; TTL=1 → "Time to live exceeded"; unknown net → "Destination Net Unreachable"; DF oversize → "Frag needed and DF set (mtu = 1400)".

## Design decisions worth being able to explain

1. **Explicit big-endian reads instead of struct casts**: no alignment/aliasing UB, no endianness bugs.
2. **Incremental checksum on TTL--**: O(1) instead of re-summing the header; verified against full recompute on 20,000 random headers.
3. **Trim to `total_len`**: Ethernet pads runts to 60 bytes; forwarding the padding as payload is a classic bug.
4. **ARP learning restricted to on-link senders**: stops off-subnet table poisoning.
5. **Bounded pending queue per next hop**: an unresolved neighbor must not let a flow consume unbounded memory.
6. **No ICMP errors about ICMP errors or fragments**: avoids storms (RFC 1812 §4.3.2.7).
7. **Pure core / thin I/O**: testability and swappable I/O backends.

## Roadmap (each item ends in a number you can put on a resume)

1. **Hot path**: remove per-packet allocation (in-place rewrite, preallocated buffers); target ≥ 2× the 7.3 Mpps baseline.
2. **LPM**: path-compressed trie → DIR-24-8 or DXR; benchmark lookup ns and memory with a real RIB (e.g. a full BGP table dump) vs the unibit trie.
3. **Batching**: `recvmmsg`/`sendmmsg`, then PACKET_MMAP rings; measure syscalls/packet and pps in the netns setup.
4. **Control plane**: ARP aging/timers + retries, static-route CLI, then RIB→FIB split with a toy RIP or OSPF-lite.
5. **Multi-core**: RSS-style flow hashing to per-core workers with lock-free SPSC rings; no shared mutable FIB on the hot path (RCU/double-buffer swap).
6. **Kernel-bypass**: AF_XDP (or DPDK) I/O backend behind the same `process()` boundary.
7. **Features**: IP fragmentation, ACL/filter stage, DSCP + token-bucket/DRR QoS, NAT44 with conntrack.
8. **Observability**: per-port counters, `perf`/flamegraph write-up, pcap capture for debugging.
