#include "binary/node_utils.h"

#include "common.h"
#include "wa_error.h"

namespace wa::binary {

const std::vector<BinaryNode>& getAllChildren(const BinaryNode& node) {
  static const std::vector<BinaryNode> empty;
  if (auto* kids = std::get_if<std::vector<BinaryNode>>(&node.content)) return *kids;
  return empty;
}

std::string firstChildTag(const BinaryNode& node) {
  const auto& kids = getAllChildren(node);
  return kids.empty() ? std::string() : kids.front().tag;
}

std::optional<Bytes> getChildBuffer(const BinaryNode& node, std::string_view tag) {
  const BinaryNode* child = getChild(node, tag);
  if (!child) return std::nullopt;
  if (auto* b = std::get_if<Bytes>(&child->content)) return *b;
  if (auto* s = std::get_if<std::string>(&child->content)) return Bytes(s->begin(), s->end());
  return std::nullopt;
}

std::optional<std::string> getChildString(const BinaryNode& node, std::string_view tag) {
  auto b = getChildBuffer(node, tag);
  if (!b) return std::nullopt;
  return std::string(b->begin(), b->end());
}

std::optional<uint64_t> getChildUInt(const BinaryNode& node, std::string_view tag, size_t length) {
  auto b = getChildBuffer(node, tag);
  if (!b || b->size() < length) return std::nullopt;
  uint64_t v = 0;
  for (size_t i = 0; i < length; ++i) v = v * 256 + (*b)[i];
  return v;
}

Result<void> assertNodeErrorFree(const BinaryNode& n) {
  if (const BinaryNode* err = getChild(n, "error")) {
    const int code = static_cast<int>(parseInt(attrOr(*err, "code", "0")).value_or(0));
    return fail(attrOr(*err, "text", "Unknown error"), code, toString(*err));
  }
  return {};
}

std::map<std::string, std::string> reduceToDictionary(const BinaryNode& n, std::string_view tag) {
  std::map<std::string, std::string> dict;
  for (const BinaryNode* c : getChildren(n, tag)) {
    std::string value = attrOr(*c, "value");
    if (value.empty()) value = attrOr(*c, "config_value");
    if (auto name = attr(*c, "name")) dict[*name] = value;
    else dict[attrOr(*c, "config_code")] = value;
  }
  return dict;
}

std::string toString(const BinaryNode& n, int indent) {
  const std::string tabs(indent, '\t');
  std::string out = tabs + "<" + n.tag;
  for (const auto& [k, v] : n.attrs) out += " " + k + "='" + v + "'";
  if (auto* kids = std::get_if<std::vector<BinaryNode>>(&n.content)) {
    out += ">\n";
    for (const auto& k : *kids) out += toString(k, indent + 1) + "\n";
    return out + tabs + "</" + n.tag + ">";
  }
  if (auto* b = std::get_if<Bytes>(&n.content)) return out + ">" + toHex(*b) + "</" + n.tag + ">";
  if (auto* s = std::get_if<std::string>(&n.content)) return out + ">" + *s + "</" + n.tag + ">";
  return out + "/>";
}

BinaryNode node(std::string tag, std::map<std::string, std::string> attrs) {
  return BinaryNode{std::move(tag), std::move(attrs), std::monostate{}};
}
BinaryNode node(std::string tag, std::map<std::string, std::string> attrs, Bytes content) {
  return BinaryNode{std::move(tag), std::move(attrs), std::move(content)};
}
BinaryNode node(std::string tag, std::map<std::string, std::string> attrs, std::vector<BinaryNode> children) {
  return BinaryNode{std::move(tag), std::move(attrs), std::move(children)};
}

Bytes encodeBigEndian(uint64_t value, size_t t) {
  Bytes a(t);
  for (size_t i = t; i-- > 0;) {
    a[i] = static_cast<uint8_t>(value & 0xff);
    value >>= 8;
  }
  return a;
}

std::vector<proto::WebMessageInfo> getBinaryNodeMessages(const BinaryNode& node) {
  std::vector<proto::WebMessageInfo> msgs;
  for (const auto& item : getAllChildren(node)) {
    if (item.tag != "message") continue;
    const auto* bytes = std::get_if<Bytes>(&item.content);
    proto::WebMessageInfo m;
    if (bytes && m.ParseFromArray(bytes->data(), static_cast<int>(bytes->size()))) msgs.push_back(std::move(m));
  }
  return msgs;
}

}  // namespace wa::binary
