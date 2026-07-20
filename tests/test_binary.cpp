#include <gtest/gtest.h>

#include "binary/binary.h"
#include "binary/node.h"

using namespace wa::binary;

static BinaryNode reencode(const BinaryNode& n) {
  return decodeBinaryNode(encodeBinaryNode(n));
}

TEST(Binary, SimpleIqRoundTrip) {
  BinaryNode n{"iq", {{"to", "@s.whatsapp.net"}, {"type", "result"}, {"id", "abc123"}},
               std::monostate{}};
  BinaryNode back = reencode(n);
  EXPECT_EQ(back.tag, "iq");
  EXPECT_EQ(back.attrs.at("type"), "result");
  EXPECT_EQ(back.attrs.at("id"), "abc123");
}

TEST(Binary, NestedWithBytesRoundTrip) {
  BinaryNode child{"ref", {}, Bytes{1, 2, 3, 4, 5}};
  BinaryNode n{"pair-device", {{"count", "1"}}, std::vector<BinaryNode>{child}};
  BinaryNode back = reencode(n);
  ASSERT_TRUE(std::holds_alternative<std::vector<BinaryNode>>(back.content));
  auto& kids = std::get<std::vector<BinaryNode>>(back.content);
  ASSERT_EQ(kids.size(), 1u);
  EXPECT_EQ(kids[0].tag, "ref");
  EXPECT_EQ(std::get<Bytes>(kids[0].content), (Bytes{1, 2, 3, 4, 5}));
}

TEST(Binary, JidAttrRoundTrip) {
  BinaryNode n{"iq", {{"to", "12345@s.whatsapp.net"}}, std::monostate{}};
  EXPECT_EQ(reencode(n).attrs.at("to"), "12345@s.whatsapp.net");
}

// --- extra round-trip cases ---

// String content, and an attr value that IS a single-byte token ("result").
// NOTE: on the wire there is no type distinction between a string and bytes
// for node *content* (both use BINARY_8), so string content decodes to Bytes.
TEST(Binary, StringContentAndTokenAttr) {
  BinaryNode n{"message", {{"type", "result"}}, std::string("hello world!")};
  BinaryNode back = reencode(n);
  EXPECT_EQ(back.tag, "message");
  EXPECT_EQ(back.attrs.at("type"), "result");
  ASSERT_TRUE(std::holds_alternative<Bytes>(back.content));
  Bytes b = std::get<Bytes>(back.content);
  EXPECT_EQ(std::string(b.begin(), b.end()), "hello world!");
}

// Nested list with multiple children (LIST_8 path), empty-content child.
TEST(Binary, NestedListMultipleChildren) {
  BinaryNode a{"a", {{"k", "1"}}, std::monostate{}};
  BinaryNode b{"b", {}, std::string("x")};
  BinaryNode n{"root", {}, std::vector<BinaryNode>{a, b}};
  BinaryNode back = reencode(n);
  auto& kids = std::get<std::vector<BinaryNode>>(back.content);
  ASSERT_EQ(kids.size(), 2u);
  EXPECT_EQ(kids[0].tag, "a");
  EXPECT_EQ(kids[0].attrs.at("k"), "1");
  EXPECT_TRUE(std::holds_alternative<std::monostate>(kids[0].content));
  EXPECT_EQ(kids[1].tag, "b");
  Bytes bc = std::get<Bytes>(kids[1].content);
  EXPECT_EQ(std::string(bc.begin(), bc.end()), "x");
}

// Nibble-packed value (digits/-/.) and hex-packed value round-trip.
TEST(Binary, PackedNibbleAndHex) {
  BinaryNode n{"x", {{"num", "123-456.789"}, {"hex", "DEADBEEF"}}, std::monostate{}};
  BinaryNode back = reencode(n);
  EXPECT_EQ(back.attrs.at("num"), "123-456.789");
  EXPECT_EQ(back.attrs.at("hex"), "DEADBEEF");
}

// Compressed bit set must throw in M1.
TEST(Binary, CompressedFrameThrows) {
  Bytes compressed{0x02, 0x00};  // flag byte with compressed bit
  EXPECT_THROW(decodeBinaryNode(compressed), std::runtime_error);
}
