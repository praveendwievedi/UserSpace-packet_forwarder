// Baseline benchmark of the forwarding core ONLY (no syscalls, no NIC).
// It isolates parse + checksum + LPM + rewrite cost; real throughput will be
// dominated by I/O until you move to batching / AF_XDP / DPDK.
#include <chrono>
#include <cstdio>
#include <random>

#include "../src/forwarder.hpp"

using namespace fwd;
using clk = std::chrono::steady_clock;

int main() {
  const Mac R0{2, 0, 0, 0, 0, 1}, R1{2, 0, 0, 0, 0, 2}, GW{2, 0, 0, 0, 0xb, 1};
  Forwarder f;
  f.add_interface({"p0", R0, 0x0A000101, 24, 1500});
  f.add_interface({"p1", R1, 0x0A000201, 24, 1500});

  // 50k pseudo-random /8../24 routes, all via one gateway, to make LPM non-trivial.
  std::mt19937 rng(1);
  for (int i = 0; i < 50000; ++i) f.add_route(rng(), uint8_t(8 + rng() % 17), 0x0A0002FE, 1);
  f.add_route(0, 0, 0x0A0002FE, 1);

  Bytes g = build_arp(2, GW, 0x0A0002FE, R1, 0x0A000201);
  Bytes gf = make_eth(R1, GW, ETH_ARP, g);
  f.process(1, gf.data(), gf.size());

  // 4096 distinct destinations so the trie walk isn't one hot cache path.
  std::vector<Bytes> pkts;
  Bytes pl(26, 0);
  for (int i = 0; i < 4096; ++i)
    pkts.push_back(make_eth(R0, {2, 0, 0, 0, 0xa, 1}, ETH_IPV4,
                            build_ipv4(0x0A000164, rng() | 0x01000000u, 17, 64, pl.data(), pl.size())));

  const long N = 5'000'000;
  uint64_t sink = 0;
  auto t0 = clk::now();
  for (long i = 0; i < N; ++i) {
    const Bytes& p = pkts[size_t(i) & 4095];
    sink += f.process(0, p.data(), p.size()).size();
  }
  double s = std::chrono::duration<double>(clk::now() - t0).count();
  std::printf("%.2f Mpps  (%.0f ns/pkt)  forwarded=%lu of %ld  [sink=%lu]\n", N / s / 1e6,
              s / N * 1e9, f.stats().fwd, N, sink);
}
