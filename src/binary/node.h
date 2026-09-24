#pragma once
#include <map>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "common.h"  // wa::Bytes

namespace wa::binary {

using wa::Bytes;

struct BinaryNode;
using NodeContent = std::variant<std::monostate, std::string, wa::Bytes, std::vector<BinaryNode>>;

struct BinaryNode {
  std::string tag;
  std::map<std::string, std::string> attrs;
  NodeContent content;
};

inline const BinaryNode* getChild(const BinaryNode& node, std::string_view tag) {
  if (auto* kids = std::get_if<std::vector<BinaryNode>>(&node.content)) {
    for (const auto& c : *kids) {
      if (c.tag == tag) return &c;
    }
  }
  return nullptr;
}

inline std::vector<const BinaryNode*> getChildren(const BinaryNode& node, std::string_view tag) {
  std::vector<const BinaryNode*> out;
  if (auto* kids = std::get_if<std::vector<BinaryNode>>(&node.content)) {
    for (const auto& c : *kids) {
      if (c.tag == tag) out.push_back(&c);
    }
  }
  return out;
}

}  // namespace wa::binary
