// AF_PACKET I/O shell around the forwarding core.
//
//   sudo ./pktfwd -i veth-r1=10.0.1.1/24 -i veth-r2=10.0.2.1/24
//                 -r 192.168.0.0/16,10.0.2.254,veth-r2
//
// IMPORTANT: do not give the kernel an IP on these interfaces, or the kernel
// stack will also answer ARP/ping and you'll see duplicate replies.
#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "forwarder.hpp"

using namespace fwd;

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int) { g_stop = 1; }

static bool parse_ip(const std::string& s, Ip4& out) {
  in_addr a;
  if (inet_pton(AF_INET, s.c_str(), &a) != 1) return false;
  out = ntohl(a.s_addr);
  return true;
}
static bool parse_cidr(const std::string& s, Ip4& ip, uint8_t& len) {
  auto sl = s.find('/');
  if (sl == std::string::npos || !parse_ip(s.substr(0, sl), ip)) return false;
  int l = std::atoi(s.c_str() + sl + 1);
  if (l < 0 || l > 32) return false;
  len = uint8_t(l);
  return true;
}

static int open_port(const std::string& name, Interface& ifc, int& ifindex) {
  int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
  if (fd < 0) { std::perror("socket(AF_PACKET) (need root/CAP_NET_RAW)"); return -1; }
  ifreq ifr{};
  std::strncpy(ifr.ifr_name, name.c_str(), IFNAMSIZ - 1);
  if (ioctl(fd, SIOCGIFINDEX, &ifr) < 0) { std::perror(("no such interface: " + name).c_str()); return -1; }
  ifindex = ifr.ifr_ifindex;
  if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) { std::perror("SIOCGIFHWADDR"); return -1; }
  std::memcpy(ifc.mac.data(), ifr.ifr_hwaddr.sa_data, 6);
  if (ioctl(fd, SIOCGIFMTU, &ifr) == 0) ifc.mtu = uint16_t(ifr.ifr_mtu);
  sockaddr_ll sll{};
  sll.sll_family = AF_PACKET;
  sll.sll_protocol = htons(ETH_P_ALL);
  sll.sll_ifindex = ifindex;
  if (bind(fd, reinterpret_cast<sockaddr*>(&sll), sizeof sll) < 0) { std::perror("bind"); return -1; }
  return fd;
}

static void print_stats(const Stats& s) {
  std::printf("\nrx=%lu fwd=%lu local=%lu | drops: malformed=%lu csum=%lu ttl=%lu noroute=%lu mtu=%lu "
              "martian=%lu notme=%lu arpq=%lu | arp_req=%lu arp_rep=%lu icmp=%lu\n",
              s.rx, s.fwd, s.local, s.drop_malformed, s.drop_csum, s.drop_ttl, s.drop_noroute,
              s.drop_mtu, s.drop_martian, s.drop_notme, s.drop_arpq, s.arp_req_tx, s.arp_rep_tx,
              s.icmp_tx);
}

int main(int argc, char** argv) {
  Forwarder f;
  std::vector<int> fds;
  std::vector<std::string> names;
  struct RouteArg { std::string pfx, gw, dev; };
  std::vector<RouteArg> routes;

  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    if ((a == "-i" || a == "-r") && i + 1 < argc) {
      std::string v = argv[++i];
      if (a == "-i") {
        auto eq = v.find('=');
        Ip4 ip; uint8_t len;
        if (eq == std::string::npos || !parse_cidr(v.substr(eq + 1), ip, len)) {
          std::fprintf(stderr, "bad -i %s (want dev=a.b.c.d/len)\n", v.c_str());
          return 2;
        }
        Interface ifc;
        ifc.name = v.substr(0, eq);
        ifc.ip = ip;
        ifc.plen = len;
        int idx;
        int fd = open_port(ifc.name, ifc, idx);
        if (fd < 0) return 1;
        f.add_interface(ifc);
        fds.push_back(fd);
        names.push_back(ifc.name);
      } else {
        size_t c1 = v.find(','), c2 = v.rfind(',');
        if (c1 == std::string::npos || c1 == c2) { std::fprintf(stderr, "bad -r (want prefix/len,gw,dev)\n"); return 2; }
        routes.push_back({v.substr(0, c1), v.substr(c1 + 1, c2 - c1 - 1), v.substr(c2 + 1)});
      }
    } else {
      std::fprintf(stderr, "usage: %s -i dev=ip/len [-i ...] [-r prefix/len,gw,dev ...]\n", argv[0]);
      return 2;
    }
  }
  if (fds.size() < 2) { std::fprintf(stderr, "need at least two -i interfaces\n"); return 2; }
  for (auto& r : routes) {
    Ip4 p, gw; uint8_t len; int dev = -1;
    for (size_t k = 0; k < names.size(); ++k) if (names[k] == r.dev) dev = int(k);
    if (!parse_cidr(r.pfx, p, len) || !parse_ip(r.gw, gw) || dev < 0) {
      std::fprintf(stderr, "bad route %s,%s,%s\n", r.pfx.c_str(), r.gw.c_str(), r.dev.c_str());
      return 2;
    }
    f.add_route(p, len, gw, dev);
  }

  struct sigaction sa{};
  sa.sa_handler = on_sig;  // no SA_RESTART: poll() returns EINTR so we can exit
  sigaction(SIGINT, &sa, nullptr);
  sigaction(SIGTERM, &sa, nullptr);

  std::vector<pollfd> pfds;
  for (int fd : fds) pfds.push_back({fd, POLLIN, 0});
  std::vector<uint8_t> buf(65536);
  std::printf("pktfwd: %zu ports up, Ctrl-C for stats\n", fds.size());

  while (!g_stop) {
    int n = poll(pfds.data(), pfds.size(), -1);
    if (n < 0) { if (errno == EINTR) continue; std::perror("poll"); break; }
    for (size_t i = 0; i < pfds.size(); ++i) {
      if (!(pfds[i].revents & POLLIN)) continue;
      sockaddr_ll from{};
      socklen_t fl = sizeof from;
      ssize_t len = recvfrom(fds[i], buf.data(), buf.size(), 0, reinterpret_cast<sockaddr*>(&from), &fl);
      if (len <= 0) continue;
      if (from.sll_pkttype == PACKET_OUTGOING) continue;  // our own transmissions
      for (auto& o : f.process(int(i), buf.data(), size_t(len)))
        if (send(fds[size_t(o.ifindex)], o.frame.data(), o.frame.size(), 0) < 0) std::perror("send");
    }
  }
  print_stats(f.stats());
  return 0;
}
