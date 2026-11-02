#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "wa_proto.h"
#include "binary/node.h"
#include "wa_error.h"

// Port of Baileys/src/WABinary/generic-utils.ts (+ small attr helpers).
namespace wa::binary {

[[nodiscard]] inline std::optional<std::string> attr(const BinaryNode& n, const std::string& key) {
  auto it = n.attrs.find(key);
  if (it == n.attrs.end()) return std::nullopt;
  return it->second;
}
[[nodiscard]] inline std::string attrOr(const BinaryNode& n, const std::string& key, const std::string& fallback = {}) {
  auto it = n.attrs.find(key);
  return it == n.attrs.end() ? fallback : it->second;
}

[[nodiscard]] const std::vector<BinaryNode>& getAllChildren(const BinaryNode& node);  // empty when no list
[[nodiscard]] std::string firstChildTag(const BinaryNode& node);                      // "" when none

// Content of child `tag` as bytes (string content converted), or nullopt.
[[nodiscard]] std::optional<Bytes> getChildBuffer(const BinaryNode& node, std::string_view tag);
[[nodiscard]] std::optional<std::string> getChildString(const BinaryNode& node, std::string_view tag);
// Big-endian unsigned from the first `length` bytes of child `tag`'s content.
[[nodiscard]] std::optional<uint64_t> getChildUInt(const BinaryNode& node, std::string_view tag, size_t length);

// Throws WaError(text, code) when the node has an <error code=.. text=../> child.
[[nodiscard]] Result<void> assertNodeErrorFree(const BinaryNode& node);

// <tag name|config_code=.. value|config_value=../> children -> map
[[nodiscard]] std::map<std::string, std::string> reduceToDictionary(const BinaryNode& node, std::string_view tag);

// getBinaryNodeMessages: the <message> children, each decoded as a
// WebMessageInfo (undecodable ones are skipped).
[[nodiscard]] std::vector<proto::WebMessageInfo> getBinaryNodeMessages(const BinaryNode& node);

// Debug rendering, like binaryNodeToString.
[[nodiscard]] std::string toString(const BinaryNode& node, int indent = 0);

// Convenience builders.
[[nodiscard]] BinaryNode node(std::string tag, std::map<std::string, std::string> attrs = {});
[[nodiscard]] BinaryNode node(std::string tag, std::map<std::string, std::string> attrs, Bytes content);
[[nodiscard]] BinaryNode node(std::string tag, std::map<std::string, std::string> attrs,
                              std::vector<BinaryNode> children);

// generics.ts encodeBigEndian: value in `t` big-endian bytes.
[[nodiscard]] Bytes encodeBigEndian(uint64_t value, size_t t = 4);

}  // namespace wa::binary
