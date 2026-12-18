// Longest-prefix-match table: a plain binary (unibit) trie.
//
// Deliberately the simplest correct structure. Lookup is O(32) pointer chases,
// which is the baseline to measure against when you replace it with a
// path-compressed trie, DIR-24-8 or DXR (see docs/ROADMAP in README).
#pragma once
#include <cstdint>
#include <vector>

#include "packet.hpp"

namespace fwd {

template <class V>
class LpmTrie {
 public:
  LpmTrie() : nodes_(1) {}

  void insert(Ip4 prefix, uint8_t len, const V& val) {
    prefix &= plen_mask(len);
    int cur = 0;
    for (int i = 0; i < len; ++i) {
      int bit = (prefix >> (31 - i)) & 1;
      if (nodes_[cur].child[bit] < 0) {
        int nx = int(nodes_.size());
        nodes_.emplace_back();
        nodes_[cur].child[bit] = nx;  // index, not reference: emplace_back may realloc
      }
      cur = nodes_[cur].child[bit];
    }
    nodes_[cur].has = true;
    nodes_[cur].val = val;
  }

  // Returns the value of the longest matching prefix, or nullptr.
  const V* lookup(Ip4 addr) const {
    const V* best = nullptr;
    int cur = 0;
    for (int i = 0;; ++i) {
      if (nodes_[cur].has) best = &nodes_[cur].val;
      if (i == 32) break;
      cur = nodes_[cur].child[(addr >> (31 - i)) & 1];
      if (cur < 0) break;
    }
    return best;
  }

  size_t node_count() const { return nodes_.size(); }

 private:
  struct Node {
    int child[2] = {-1, -1};
    bool has = false;
    V val{};
  };
  std::vector<Node> nodes_;
};

}  // namespace fwd
