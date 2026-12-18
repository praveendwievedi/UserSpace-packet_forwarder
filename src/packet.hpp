// Wire-format helpers: byte access, Internet checksum, Ethernet/IPv4/ARP.
// All parsing goes through explicit big-endian reads (no struct casting),
// so there is no alignment or strict-aliasing UB and no host-endianness bug.
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace fwd {

using Bytes = std::vector<uint8_t>;
using Mac = std::array<uint8_t, 6>;
using Ip4 = uint32_t;  // host byte order, e.g. 10.0.0.1 == 0x0A000001

constexpr size_t ETH_HDR_LEN = 14;
constexpr size_t IP_MIN_HLEN = 20;
constexpr size_t ARP_LEN = 28;
constexpr uint16_t ETH_IPV4 = 0x0800;
constexpr uint16_t ETH_ARP = 0x0806;
constexpr uint8_t PROTO_ICMP = 1;
constexpr uint16_t IP_DF = 0x4000;
constexpr uint16_t IP_MF = 0x2000;
constexpr uint16_t IP_OFFMASK = 0x1fff;
constexpr Mac MAC_BCAST = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

inline uint16_t rd16(const uint8_t* p) { return uint16_t((p[0] << 8) | p[1]); }
inline uint32_t rd32(const uint8_t* p) {
  return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3];
}
inline void wr16(uint8_t* p, uint16_t v) { p[0] = uint8_t(v >> 8); p[1] = uint8_t(v); }
inline void wr32(uint8_t* p, uint32_t v) {
  p[0] = uint8_t(v >> 24); p[1] = uint8_t(v >> 16); p[2] = uint8_t(v >> 8); p[3] = uint8_t(v);
}

inline uint32_t plen_mask(uint8_t len) { return len == 0 ? 0u : (~0u << (32 - len)); }

// RFC 1071 one's-complement sum. Returns the value to store in the checksum
// field (computed with that field zeroed). Over a header that already holds a
// correct checksum the result is 0.
inline uint16_t inet_checksum(const uint8_t* d, size_t n) {
  uint32_t sum = 0;
  while (n > 1) { sum += (uint32_t(d[0]) << 8) | d[1]; d += 2; n -= 2; }
  if (n) sum += uint32_t(d[0]) << 8;
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
  return uint16_t(~sum & 0xffff);
}

// RFC 1624 eq.3: HC' = ~(~HC + ~m + m'). Used for the TTL decrement so the
// fast path never re-sums the whole header.
inline uint16_t csum_update16(uint16_t hc, uint16_t old_w, uint16_t new_w) {
  uint32_t sum = uint32_t(uint16_t(~hc)) + uint16_t(~old_w) + new_w;
  sum = (sum & 0xffff) + (sum >> 16);
  sum = (sum & 0xffff) + (sum >> 16);
  return uint16_t(~sum & 0xffff);
}

struct Ipv4View {
  uint8_t ihl = 0;  // header length in bytes
  uint8_t tos = 0;
  uint16_t total_len = 0;
  uint16_t id = 0;
  uint16_t frag = 0;  // flags + fragment offset
  uint8_t ttl = 0;
  uint8_t proto = 0;
  Ip4 src = 0, dst = 0;
};

enum class ParseResult { Ok, Malformed, BadChecksum };

// p points at the IPv4 header, avail = bytes available from p.
inline ParseResult parse_ipv4(const uint8_t* p, size_t avail, Ipv4View& v) {
  if (avail < IP_MIN_HLEN) return ParseResult::Malformed;
  if ((p[0] >> 4) != 4) return ParseResult::Malformed;
  v.ihl = uint8_t((p[0] & 0x0f) * 4);
  if (v.ihl < IP_MIN_HLEN || v.ihl > avail) return ParseResult::Malformed;
  v.tos = p[1];
  v.total_len = rd16(p + 2);
  if (v.total_len < v.ihl || v.total_len > avail) return ParseResult::Malformed;
  v.id = rd16(p + 4);
  v.frag = rd16(p + 6);
  v.ttl = p[8];
  v.proto = p[9];
  v.src = rd32(p + 12);
  v.dst = rd32(p + 16);
  if (inet_checksum(p, v.ihl) != 0) return ParseResult::BadChecksum;
  return ParseResult::Ok;
}

inline Bytes build_ipv4(Ip4 src, Ip4 dst, uint8_t proto, uint8_t ttl, const uint8_t* payload,
                        size_t plen, uint16_t frag = 0, uint16_t id = 0) {
  Bytes b(IP_MIN_HLEN + plen);
  b[0] = 0x45;
  wr16(&b[2], uint16_t(b.size()));
  wr16(&b[4], id);
  wr16(&b[6], frag);
  b[8] = ttl;
  b[9] = proto;
  wr32(&b[12], src);
  wr32(&b[16], dst);
  wr16(&b[10], inet_checksum(b.data(), IP_MIN_HLEN));
  if (plen) std::memcpy(&b[IP_MIN_HLEN], payload, plen);
  return b;
}

inline Bytes make_eth(const Mac& dst, const Mac& src, uint16_t type, const Bytes& payload) {
  Bytes f(ETH_HDR_LEN + payload.size());
  std::memcpy(&f[0], dst.data(), 6);
  std::memcpy(&f[6], src.data(), 6);
  wr16(&f[12], type);
  if (!payload.empty()) std::memcpy(&f[ETH_HDR_LEN], payload.data(), payload.size());
  return f;
}

inline Bytes build_arp(uint16_t op, const Mac& smac, Ip4 sip, const Mac& tmac, Ip4 tip) {
  Bytes a(ARP_LEN);
  wr16(&a[0], 1);       // hardware type: Ethernet
  wr16(&a[2], ETH_IPV4);  // protocol type
  a[4] = 6;
  a[5] = 4;
  wr16(&a[6], op);
  std::memcpy(&a[8], smac.data(), 6);
  wr32(&a[14], sip);
  std::memcpy(&a[18], tmac.data(), 6);
  wr32(&a[24], tip);
  return a;
}

}  // namespace fwd
