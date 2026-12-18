#include "forwarder.hpp"

#include <algorithm>

namespace fwd {

int Forwarder::add_interface(const Interface& ifc) {
  ifs_.push_back(ifc);
  int idx = int(ifs_.size()) - 1;
  add_route(ifc.ip & plen_mask(ifc.plen), ifc.plen, 0, idx);  // connected route
  return idx;
}

void Forwarder::add_route(Ip4 prefix, uint8_t len, Ip4 gw, int ifindex) {
  Route r{prefix & plen_mask(len), len, gw, ifindex};
  fib_.insert(r.prefix, len, r);
}

bool Forwarder::is_local(Ip4 a) const {
  for (const auto& i : ifs_)
    if (i.ip == a) return true;
  return false;
}

std::vector<Out> Forwarder::process(int in_if, const uint8_t* d, size_t n) {
  std::vector<Out> out;
  ++st_.rx;
  if (n < ETH_HDR_LEN) { ++st_.drop_malformed; return out; }
  const Interface& ifc = ifs_.at(size_t(in_if));
  Mac dmac;
  std::memcpy(dmac.data(), d, 6);
  if (dmac != MAC_BCAST && dmac != ifc.mac) { ++st_.drop_notme; return out; }
  uint16_t et = rd16(d + 12);
  if (et == ETH_ARP) handle_arp(in_if, d + ETH_HDR_LEN, n - ETH_HDR_LEN, out);
  else if (et == ETH_IPV4) handle_ipv4(in_if, d + ETH_HDR_LEN, n - ETH_HDR_LEN, out);
  return out;  // other ethertypes (IPv6, LLDP, ...) are ignored
}

// ---------------------------------------------------------------- ARP

void Forwarder::handle_arp(int in_if, const uint8_t* p, size_t avail, std::vector<Out>& out) {
  if (avail < ARP_LEN) { ++st_.drop_malformed; return; }
  if (rd16(p) != 1 || rd16(p + 2) != ETH_IPV4 || p[4] != 6 || p[5] != 4) return;
  const Interface& ifc = ifs_[size_t(in_if)];
  uint16_t op = rd16(p + 6);
  Mac sha;
  std::memcpy(sha.data(), p + 8, 6);
  Ip4 spa = rd32(p + 14), tpa = rd32(p + 24);

  // Only learn on-link senders; otherwise any host could poison the table
  // with addresses that don't belong on this segment.
  bool onlink = spa != 0 && (spa & plen_mask(ifc.plen)) == (ifc.ip & plen_mask(ifc.plen));
  if (onlink) learn(in_if, spa, sha, out);

  if (op == 1 && tpa == ifc.ip) {
    Bytes reply = build_arp(2, ifc.mac, ifc.ip, sha, spa);
    out.push_back({in_if, make_eth(sha, ifc.mac, ETH_ARP, reply)});
    ++st_.arp_rep_tx;
  }
}

void Forwarder::learn(int ifindex, Ip4 ip, const Mac& mac, std::vector<Out>& out) {
  uint64_t k = nkey(ifindex, ip);
  neigh_[k] = mac;
  auto it = pending_.find(k);
  if (it == pending_.end()) return;
  const Interface& oi = ifs_[size_t(ifindex)];
  for (auto& pkt : it->second) out.push_back({ifindex, make_eth(mac, oi.mac, ETH_IPV4, pkt)});
  pending_.erase(it);
}

void Forwarder::send_arp_request(int ifindex, Ip4 target, std::vector<Out>& out) {
  const Interface& oi = ifs_[size_t(ifindex)];
  Mac zero{};
  out.push_back({ifindex, make_eth(MAC_BCAST, oi.mac, ETH_ARP,
                                   build_arp(1, oi.mac, oi.ip, zero, target))});
  ++st_.arp_req_tx;
}

// ---------------------------------------------------------------- IPv4

void Forwarder::handle_ipv4(int in_if, const uint8_t* p, size_t avail, std::vector<Out>& out) {
  Ipv4View v;
  switch (parse_ipv4(p, avail, v)) {
    case ParseResult::Malformed: ++st_.drop_malformed; return;
    case ParseResult::BadChecksum: ++st_.drop_csum; return;
    case ParseResult::Ok: break;
  }
  // Martians (RFC 1812 sec 5.3.7): never forward these.
  auto cls = [](Ip4 a) { return a >> 28; };
  if (v.src == 0 || cls(v.src) >= 0xE || (v.src >> 24) == 127 || v.dst == 0 ||
      v.dst == 0xffffffffu || cls(v.dst) == 0xE || (v.dst >> 24) == 127) {
    ++st_.drop_martian;
    return;
  }

  if (is_local(v.dst)) { handle_local(in_if, p, v, out); return; }

  if (v.ttl <= 1) {
    ++st_.drop_ttl;
    send_icmp_error(in_if, p, v, 11, 0, 0, out);  // time exceeded in transit
    return;
  }
  const Route* r = fib_.lookup(v.dst);
  if (!r) {
    ++st_.drop_noroute;
    send_icmp_error(in_if, p, v, 3, 0, 0, out);  // net unreachable
    return;
  }
  const Interface& oi = ifs_[size_t(r->ifindex)];
  if (v.total_len > oi.mtu) {
    ++st_.drop_mtu;  // fragmentation is a roadmap item; DF packets get PMTUD feedback
    if (v.frag & IP_DF) send_icmp_error(in_if, p, v, 3, 4, oi.mtu, out);
    return;
  }

  // Trim any Ethernet padding using total_len, then decrement TTL and fix the
  // checksum incrementally (RFC 1624) instead of re-summing the header.
  Bytes pkt(p, p + v.total_len);
  uint16_t old_w = rd16(&pkt[8]);
  pkt[8]--;
  uint16_t new_w = rd16(&pkt[8]);
  wr16(&pkt[10], csum_update16(rd16(&pkt[10]), old_w, new_w));
  ++st_.fwd;
  send_ip(std::move(pkt), *r, v.dst, out);
}

void Forwarder::send_ip(Bytes pkt, const Route& r, Ip4 dst, std::vector<Out>& out) {
  Ip4 nh = r.gw ? r.gw : dst;
  uint64_t k = nkey(r.ifindex, nh);
  const Interface& oi = ifs_[size_t(r.ifindex)];
  auto it = neigh_.find(k);
  if (it != neigh_.end()) {
    out.push_back({r.ifindex, make_eth(it->second, oi.mac, ETH_IPV4, pkt)});
    return;
  }
  auto& q = pending_[k];
  if (q.size() >= kMaxPending) { ++st_.drop_arpq; return; }
  q.push_back(std::move(pkt));
  send_arp_request(r.ifindex, nh, out);  // bounded by kMaxPending; real timers are a TODO
}

// ---------------------------------------------------------------- ICMP

void Forwarder::send_icmp_error(int in_if, const uint8_t* p, const Ipv4View& v, uint8_t type,
                                uint8_t code, uint16_t next_hop_mtu, std::vector<Out>& out) {
  // RFC 1812 4.3.2.7: no errors about fragments or about other ICMP errors.
  if (v.frag & IP_OFFMASK) return;
  if (v.proto == PROTO_ICMP && v.total_len > v.ihl) {
    uint8_t t = p[v.ihl];
    if (t != 0 && t != 8) return;  // only echo request/reply may trigger an error
  }
  size_t quote = std::min<size_t>(v.total_len, size_t(v.ihl) + 8);
  Bytes icmp(8 + quote, 0);
  icmp[0] = type;
  icmp[1] = code;
  wr16(&icmp[6], next_hop_mtu);  // "next-hop MTU" for type 3 code 4, else 0
  std::memcpy(&icmp[8], p, quote);
  wr16(&icmp[2], inet_checksum(icmp.data(), icmp.size()));

  const Route* r = fib_.lookup(v.src);
  if (!r) return;
  Bytes pkt = build_ipv4(ifs_[size_t(in_if)].ip, v.src, PROTO_ICMP, 64, icmp.data(), icmp.size());
  ++st_.icmp_tx;
  send_ip(std::move(pkt), *r, v.src, out);
}

void Forwarder::handle_local(int, const uint8_t* p, const Ipv4View& v, std::vector<Out>& out) {
  ++st_.local;
  if (v.proto != PROTO_ICMP || (v.frag & IP_OFFMASK)) return;
  size_t ilen = v.total_len - v.ihl;
  if (ilen < 8 || p[v.ihl] != 8) return;                       // echo request only
  if (inet_checksum(p + v.ihl, ilen) != 0) { ++st_.drop_csum; return; }
  Bytes icmp(p + v.ihl, p + v.total_len);
  icmp[0] = 0;  // echo reply
  wr16(&icmp[2], 0);
  wr16(&icmp[2], inet_checksum(icmp.data(), icmp.size()));
  const Route* r = fib_.lookup(v.src);
  if (!r) return;
  Bytes pkt = build_ipv4(v.dst, v.src, PROTO_ICMP, 64, icmp.data(), icmp.size());
  ++st_.icmp_tx;
  send_ip(std::move(pkt), *r, v.src, out);
}

}  // namespace fwd
