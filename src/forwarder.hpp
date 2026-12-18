// The forwarding core. Pure logic: frame in -> frames out. No sockets, no
// clocks, no globals, so every behaviour is unit-testable and the I/O layer
// (AF_PACKET now; AF_XDP/DPDK later) can be swapped without touching it.
#pragma once
#include <deque>
#include <string>
#include <unordered_map>
#include <vector>

#include "lpm.hpp"
#include "packet.hpp"

namespace fwd {

struct Interface {
  std::string name;
  Mac mac{};
  Ip4 ip = 0;
  uint8_t plen = 24;
  uint16_t mtu = 1500;  // IP MTU (excludes the 14-byte Ethernet header)
};

struct Route {
  Ip4 prefix = 0;
  uint8_t len = 0;
  Ip4 gw = 0;  // 0 => directly connected, ARP for the destination itself
  int ifindex = -1;
};

struct Out {
  int ifindex;
  Bytes frame;
};

struct Stats {
  uint64_t rx = 0, fwd = 0, local = 0;
  uint64_t drop_malformed = 0, drop_csum = 0, drop_ttl = 0, drop_noroute = 0;
  uint64_t drop_mtu = 0, drop_martian = 0, drop_notme = 0, drop_arpq = 0;
  uint64_t arp_req_tx = 0, arp_rep_tx = 0, icmp_tx = 0;
};

class Forwarder {
 public:
  // Adds an interface and its connected route; returns its index.
  int add_interface(const Interface& ifc);
  void add_route(Ip4 prefix, uint8_t len, Ip4 gw, int ifindex);

  // Process one received Ethernet frame. Returns frames to transmit.
  std::vector<Out> process(int in_if, const uint8_t* data, size_t len);

  const Stats& stats() const { return st_; }
  const Interface& iface(int i) const { return ifs_.at(size_t(i)); }
  size_t num_ifaces() const { return ifs_.size(); }

 private:
  static constexpr size_t kMaxPending = 8;  // packets parked per unresolved next hop

  void handle_arp(int in_if, const uint8_t* p, size_t avail, std::vector<Out>& out);
  void handle_ipv4(int in_if, const uint8_t* p, size_t avail, std::vector<Out>& out);
  void handle_local(int in_if, const uint8_t* p, const Ipv4View& v, std::vector<Out>& out);
  void send_icmp_error(int in_if, const uint8_t* p, const Ipv4View& v, uint8_t type,
                       uint8_t code, uint16_t next_hop_mtu, std::vector<Out>& out);
  // Route a locally built/forwarded IP packet: resolve next hop, emit or park.
  void send_ip(Bytes pkt, const Route& r, Ip4 dst, std::vector<Out>& out);
  void send_arp_request(int ifindex, Ip4 target, std::vector<Out>& out);
  void learn(int ifindex, Ip4 ip, const Mac& mac, std::vector<Out>& out);
  bool is_local(Ip4 a) const;

  static uint64_t nkey(int ifindex, Ip4 ip) { return (uint64_t(uint32_t(ifindex)) << 32) | ip; }

  std::vector<Interface> ifs_;
  LpmTrie<Route> fib_;
  std::unordered_map<uint64_t, Mac> neigh_;                   // (ifindex, ip) -> mac
  std::unordered_map<uint64_t, std::deque<Bytes>> pending_;   // awaiting ARP
  Stats st_;
};

}  // namespace fwd
