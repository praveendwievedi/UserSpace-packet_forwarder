// Dependency-free unit tests. Build: make test
#include <cstdio>
#include <cstdlib>
#include <random>

#include "../src/forwarder.hpp"

using namespace fwd;

static int g_fail = 0, g_checks = 0;
#define CHECK(c)                                                          \
  do {                                                                    \
    ++g_checks;                                                           \
    if (!(c)) { ++g_fail; std::printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); } \
  } while (0)

constexpr Ip4 ip(int a, int b, int c, int d) { return (Ip4(a) << 24) | (b << 16) | (c << 8) | d; }

const Mac R0{2, 0, 0, 0, 0, 1}, R1{2, 0, 0, 0, 0, 2};   // router port MACs
const Mac HA{2, 0, 0, 0, 0xa, 1}, GW{2, 0, 0, 0, 0xb, 1};  // host A (port0 side), gateway (port1 side)

// Topology: port0 10.0.1.1/24, port1 10.0.2.1/24 mtu 1500,
//           192.168.0.0/16 via 10.0.2.254 on port1.  No default route.
static Forwarder make_router() {
  Forwarder f;
  f.add_interface({"p0", R0, ip(10, 0, 1, 1), 24, 1500});
  f.add_interface({"p1", R1, ip(10, 0, 2, 1), 24, 1500});
  f.add_route(ip(192, 168, 0, 0), 16, ip(10, 0, 2, 254), 1);
  return f;
}

static Bytes udp_like(Ip4 src, Ip4 dst, uint8_t ttl, size_t payload = 20, uint16_t frag = 0) {
  Bytes pl(payload, 0xab);
  return build_ipv4(src, dst, 17, ttl, pl.data(), pl.size(), frag, 0x1234);
}
static Bytes frame(const Mac& d, const Mac& s, const Bytes& ippkt) { return make_eth(d, s, ETH_IPV4, ippkt); }

// Teach the router the ARP entries for host A and the gateway.
static void prime_arp(Forwarder& f) {
  Bytes a = build_arp(2, HA, ip(10, 0, 1, 100), R0, ip(10, 0, 1, 1));
  f.process(0, make_eth(R0, HA, ETH_ARP, a).data(), ETH_HDR_LEN + ARP_LEN);
  Bytes g = build_arp(2, GW, ip(10, 0, 2, 254), R1, ip(10, 0, 2, 1));
  f.process(1, make_eth(R1, GW, ETH_ARP, g).data(), ETH_HDR_LEN + ARP_LEN);
}

static std::vector<Out> feed(Forwarder& f, int in, const Bytes& fr) { return f.process(in, fr.data(), fr.size()); }
static bool mac_eq(const uint8_t* p, const Mac& m) { return std::memcmp(p, m.data(), 6) == 0; }

static void test_checksum() {
  std::puts("checksum");
  // Textbook header (Wikipedia IPv4 example): checksum field is 0xb861.
  uint8_t h[20] = {0x45, 0, 0, 0x73, 0, 0, 0x40, 0, 0x40, 0x11, 0, 0, 0xc0, 0xa8, 0, 1, 0xc0, 0xa8, 0, 0xc7};
  CHECK(inet_checksum(h, 20) == 0xb861);
  wr16(h + 10, 0xb861);
  CHECK(inet_checksum(h, 20) == 0);

  // Incremental TTL update must equal a full recompute, for any header.
  std::mt19937 rng(42);
  int bad = 0;
  for (int i = 0; i < 20000; ++i) {
    Bytes pkt = build_ipv4(rng(), rng(), uint8_t(rng()), uint8_t(2 + rng() % 250), nullptr, 0, uint16_t(rng()), uint16_t(rng()));
    uint16_t ow = rd16(&pkt[8]);
    pkt[8]--;
    uint16_t nw = rd16(&pkt[8]);
    wr16(&pkt[10], csum_update16(rd16(&pkt[10]), ow, nw));
    if (inet_checksum(pkt.data(), 20) != 0) ++bad;
  }
  CHECK(bad == 0);
}

static void test_lpm() {
  std::puts("lpm");
  LpmTrie<int> t;
  CHECK(t.lookup(ip(1, 2, 3, 4)) == nullptr);
  t.insert(0, 0, 1);                       // default
  t.insert(ip(10, 0, 0, 0), 8, 2);
  t.insert(ip(10, 1, 0, 0), 16, 3);
  t.insert(ip(10, 1, 2, 3), 32, 4);
  t.insert(ip(10, 1, 9, 77), 24, 5);       // host bits must be masked off
  CHECK(*t.lookup(ip(8, 8, 8, 8)) == 1);
  CHECK(*t.lookup(ip(10, 9, 9, 9)) == 2);
  CHECK(*t.lookup(ip(10, 1, 5, 5)) == 3);
  CHECK(*t.lookup(ip(10, 1, 2, 3)) == 4);
  CHECK(*t.lookup(ip(10, 1, 2, 4)) == 3);
  CHECK(*t.lookup(ip(10, 1, 9, 1)) == 5);
  LpmTrie<int> e;
  e.insert(ip(172, 16, 0, 0), 12, 7);
  CHECK(e.lookup(ip(10, 0, 0, 1)) == nullptr);  // no default => no match
  CHECK(*e.lookup(ip(172, 31, 255, 255)) == 7);
  CHECK(e.lookup(ip(172, 32, 0, 0)) == nullptr);
}

static void test_forward_hit() {
  std::puts("forward (ARP hit)");
  Forwarder f = make_router();
  prime_arp(f);
  Bytes in = frame(R0, HA, udp_like(ip(10, 0, 1, 100), ip(192, 168, 5, 5), 64));
  auto out = feed(f, 0, in);
  CHECK(out.size() == 1);
  if (out.size() != 1) return;
  const Bytes& fr = out[0].frame;
  CHECK(out[0].ifindex == 1);
  CHECK(mac_eq(&fr[0], GW) && mac_eq(&fr[6], R1));  // L2 rewritten
  CHECK(rd16(&fr[12]) == ETH_IPV4);
  CHECK(fr[ETH_HDR_LEN + 8] == 63);                     // TTL--
  CHECK(inet_checksum(&fr[ETH_HDR_LEN], 20) == 0);      // still valid
  CHECK(fr.size() == in.size());
  CHECK(f.stats().fwd == 1);
  // Connected destination: ARPs for the host itself, not a gateway.
  out = feed(f, 1, frame(R1, GW, udp_like(ip(192, 168, 1, 1), ip(10, 0, 1, 100), 10)));
  CHECK(out.size() == 1 && out[0].ifindex == 0 && mac_eq(&out[0].frame[0], HA));
}

static void test_padding_trim() {
  std::puts("ethernet padding trimmed");
  Forwarder f = make_router();
  prime_arp(f);
  Bytes in = frame(R0, HA, udp_like(ip(10, 0, 1, 100), ip(192, 168, 5, 5), 64, 4));
  size_t real = in.size();
  in.resize(60, 0);  // NIC padding to the 60-byte minimum
  auto out = feed(f, 0, in);
  CHECK(out.size() == 1 && out[0].frame.size() == real);
}

static void test_arp_miss_then_flush() {
  std::puts("ARP miss -> request -> reply -> flush");
  Forwarder f = make_router();
  Bytes in = frame(R0, HA, udp_like(ip(10, 0, 1, 100), ip(192, 168, 5, 5), 64));
  auto out = feed(f, 0, in);
  CHECK(out.size() == 1);
  if (out.size() != 1) return;
  const Bytes& req = out[0].frame;
  CHECK(out[0].ifindex == 1 && mac_eq(&req[0], MAC_BCAST) && rd16(&req[12]) == ETH_ARP);
  CHECK(rd16(&req[ETH_HDR_LEN + 6]) == 1 && rd32(&req[ETH_HDR_LEN + 24]) == ip(10, 0, 2, 254));
  CHECK(rd32(&req[ETH_HDR_LEN + 14]) == ip(10, 0, 2, 1));
  // Gateway answers; the parked packet must come out, TTL already decremented.
  Bytes rep = build_arp(2, GW, ip(10, 0, 2, 254), R1, ip(10, 0, 2, 1));
  out = feed(f, 1, make_eth(R1, GW, ETH_ARP, rep));
  CHECK(out.size() == 1);
  if (out.size() == 1) {
    CHECK(mac_eq(&out[0].frame[0], GW) && out[0].frame[ETH_HDR_LEN + 8] == 63);
    CHECK(inet_checksum(&out[0].frame[ETH_HDR_LEN], 20) == 0);
  }
  // Pending queue is bounded.
  Forwarder g = make_router();
  for (int i = 0; i < 20; ++i) feed(g, 0, in);
  CHECK(g.stats().drop_arpq == 12);
}

static void test_arp_reply_to_us() {
  std::puts("ARP request for router IP");
  Forwarder f = make_router();
  Mac z{};
  Bytes rq = build_arp(1, HA, ip(10, 0, 1, 100), z, ip(10, 0, 1, 1));
  auto out = feed(f, 0, make_eth(MAC_BCAST, HA, ETH_ARP, rq));
  CHECK(out.size() == 1);
  if (out.size() != 1) return;
  const Bytes& r = out[0].frame;
  CHECK(mac_eq(&r[0], HA) && rd16(&r[ETH_HDR_LEN + 6]) == 2 && mac_eq(&r[ETH_HDR_LEN + 8], R0));
  CHECK(rd32(&r[ETH_HDR_LEN + 14]) == ip(10, 0, 1, 1));
  // Request for someone else's IP: no reply.
  Bytes other = build_arp(1, HA, ip(10, 0, 1, 100), z, ip(10, 0, 1, 77));
  CHECK(feed(f, 0, make_eth(MAC_BCAST, HA, ETH_ARP, other)).empty());
  // Off-subnet sender must not be learned (poisoning guard).
  Forwarder g = make_router();
  Bytes evil = build_arp(2, HA, ip(192, 168, 9, 9), R0, ip(10, 0, 1, 1));
  feed(g, 0, make_eth(R0, HA, ETH_ARP, evil));
  auto o2 = feed(g, 0, frame(R0, HA, udp_like(ip(10, 0, 1, 100), ip(10, 0, 1, 50), 64)));
  CHECK(o2.size() == 1 && rd16(&o2[0].frame[12]) == ETH_ARP);  // still has to ARP
}

static void test_ttl_expired() {
  std::puts("TTL expired -> ICMP time exceeded");
  Forwarder f = make_router();
  prime_arp(f);
  Bytes orig = udp_like(ip(10, 0, 1, 100), ip(192, 168, 5, 5), 1);
  auto out = feed(f, 0, frame(R0, HA, orig));
  CHECK(out.size() == 1);
  if (out.size() != 1) return;
  const Bytes& fr = out[0].frame;
  CHECK(out[0].ifindex == 0 && mac_eq(&fr[0], HA));
  const uint8_t* ipp = &fr[ETH_HDR_LEN];
  CHECK(inet_checksum(ipp, 20) == 0);
  CHECK(rd32(ipp + 12) == ip(10, 0, 1, 1) && rd32(ipp + 16) == ip(10, 0, 1, 100) && ipp[9] == 1);
  CHECK(ipp[20] == 11 && ipp[21] == 0);
  CHECK(inet_checksum(ipp + 20, rd16(ipp + 2) - 20) == 0);
  CHECK(std::memcmp(ipp + 28, orig.data(), 28) == 0);  // quotes original header + 8 bytes
  CHECK(f.stats().drop_ttl == 1);
  // No ICMP error about an ICMP error.
  Bytes icmp_err(8, 0);
  icmp_err[0] = 3;
  Bytes e = build_ipv4(ip(10, 0, 1, 100), ip(192, 168, 5, 5), 1, 1, icmp_err.data(), 8);
  CHECK(feed(f, 0, frame(R0, HA, e)).empty());
}

static void test_no_route() {
  std::puts("no route -> ICMP net unreachable");
  Forwarder f = make_router();
  prime_arp(f);
  auto out = feed(f, 0, frame(R0, HA, udp_like(ip(10, 0, 1, 100), ip(172, 16, 0, 1), 64)));
  CHECK(out.size() == 1 && out[0].ifindex == 0);
  if (out.size() == 1) CHECK(out[0].frame[ETH_HDR_LEN + 20] == 3 && out[0].frame[ETH_HDR_LEN + 21] == 0);
  CHECK(f.stats().drop_noroute == 1);
}

static void test_mtu() {
  std::puts("MTU / DF");
  Forwarder f = make_router();
  prime_arp(f);
  Bytes big_df = udp_like(ip(10, 0, 1, 100), ip(192, 168, 5, 5), 64, 1600 - 20, IP_DF);
  auto out = feed(f, 0, frame(R0, HA, big_df));
  CHECK(out.size() == 1);
  if (out.size() == 1) {
    const uint8_t* ic = &out[0].frame[ETH_HDR_LEN + 20];
    CHECK(ic[0] == 3 && ic[1] == 4 && rd16(ic + 6) == 1500);  // frag needed, next-hop MTU
  }
  Bytes big = udp_like(ip(10, 0, 1, 100), ip(192, 168, 5, 5), 64, 1600 - 20, 0);
  CHECK(feed(f, 0, frame(R0, HA, big)).empty());  // no DF: silently dropped (no fragmenter yet)
  CHECK(f.stats().drop_mtu == 2);
  Bytes ok = udp_like(ip(10, 0, 1, 100), ip(192, 168, 5, 5), 64, 1500 - 20, IP_DF);
  CHECK(feed(f, 0, frame(R0, HA, ok)).size() == 1);  // exactly MTU passes
}

static void test_drops() {
  std::puts("validation drops");
  Forwarder f = make_router();
  prime_arp(f);
  Bytes p = udp_like(ip(10, 0, 1, 100), ip(192, 168, 5, 5), 64);
  Bytes bad = p;
  bad[12] ^= 0x01;  // corrupt src without fixing checksum
  CHECK(feed(f, 0, frame(R0, HA, bad)).empty() && f.stats().drop_csum == 1);
  Bytes v6 = p;
  v6[0] = 0x65;
  CHECK(feed(f, 0, frame(R0, HA, v6)).empty() && f.stats().drop_malformed == 1);
  Bytes shortp(p.begin(), p.begin() + 10);
  CHECK(feed(f, 0, frame(R0, HA, shortp)).empty() && f.stats().drop_malformed == 2);
  Bytes lying = p;
  wr16(&lying[2], 5000);  // total_len beyond the frame
  wr16(&lying[10], 0);
  wr16(&lying[10], inet_checksum(lying.data(), 20));
  CHECK(feed(f, 0, frame(R0, HA, lying)).empty() && f.stats().drop_malformed == 3);
  CHECK(feed(f, 0, frame(Mac{2, 9, 9, 9, 9, 9}, HA, p)).empty() && f.stats().drop_notme == 1);
  CHECK(feed(f, 0, frame(R0, HA, udp_like(ip(127, 0, 0, 1), ip(192, 168, 5, 5), 64))).empty());
  CHECK(feed(f, 0, frame(R0, HA, udp_like(ip(10, 0, 1, 100), ip(224, 0, 0, 5), 64))).empty());
  CHECK(f.stats().drop_martian == 2);
  CHECK(feed(f, 0, Bytes(5, 0)).empty());  // runt frame
}

static void test_echo() {
  std::puts("ICMP echo to router");
  Forwarder f = make_router();
  prime_arp(f);
  Bytes icmp = {8, 0, 0, 0, 0x12, 0x34, 0, 1, 'h', 'i'};
  wr16(&icmp[2], inet_checksum(icmp.data(), icmp.size()));
  Bytes pkt = build_ipv4(ip(10, 0, 1, 100), ip(10, 0, 1, 1), 1, 64, icmp.data(), icmp.size());
  auto out = feed(f, 0, frame(R0, HA, pkt));
  CHECK(out.size() == 1);
  if (out.size() != 1) return;
  const uint8_t* ipp = &out[0].frame[ETH_HDR_LEN];
  CHECK(mac_eq(&out[0].frame[0], HA) && rd32(ipp + 12) == ip(10, 0, 1, 1) && rd32(ipp + 16) == ip(10, 0, 1, 100));
  CHECK(ipp[20] == 0 && inet_checksum(ipp + 20, rd16(ipp + 2) - 20) == 0);
  CHECK(std::memcmp(ipp + 24, icmp.data() + 4, 6) == 0);  // id/seq/payload echoed
  CHECK(f.stats().local == 1);
}

int main() {
  test_checksum();
  test_lpm();
  test_forward_hit();
  test_padding_trim();
  test_arp_miss_then_flush();
  test_arp_reply_to_us();
  test_ttl_expired();
  test_no_route();
  test_mtu();
  test_drops();
  test_echo();
  std::printf("\n%d checks, %d failed\n", g_checks, g_fail);
  return g_fail ? 1 : 0;
}
