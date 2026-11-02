#include <gtest/gtest.h>

#include "binary/binary.h"
#include "binary/constants.h"
#include "binary/node.h"
#include "binary/node_utils.h"

#include <zlib.h>

#include <algorithm>

using namespace wa::binary;

static BinaryNode reencode(const BinaryNode& n) { return decodeBinaryNode(encodeBinaryNode(n)).value(); }

TEST(Binary, SimpleIqRoundTrip) {
  BinaryNode n{"iq", {{"to", "@s.whatsapp.net"}, {"type", "result"}, {"id", "abc123"}}, std::monostate{}};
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

// A compressed frame (flag 0x02) is zlib-inflated before decoding.
TEST(Binary, CompressedFrameInflates) {
  BinaryNode n{"ib", {{"from", "@s.whatsapp.net"}}, std::string("payload")};
  Bytes plain = encodeBinaryNode(n);
  Bytes body(plain.begin() + 1, plain.end());
  uLongf cap = compressBound(body.size());
  Bytes z(cap);
  ASSERT_EQ(compress(z.data(), &cap, body.data(), body.size()), Z_OK);
  z.resize(cap);
  Bytes frame{0x02};
  frame.insert(frame.end(), z.begin(), z.end());
  BinaryNode back = decodeBinaryNode(frame).value();
  EXPECT_EQ(back.tag, "ib");
  EXPECT_EQ(back.attrs.at("from"), "@s.whatsapp.net");
}

TEST(Binary, CorruptCompressedFrameIsAnError) {
  Bytes compressed{0x02, 0x00};
  auto r = decodeBinaryNode(compressed);
  ASSERT_FALSE(r);
  EXPECT_EQ(r.error().statusCode, 400);
}

// Device JIDs go over the wire as AD_JID with a domain byte; LID/hosted
// servers must survive the round trip (pair-success carries device lid).
TEST(Binary, AdJidDomainsRoundTrip) {
  for (const char* jid :
       {"1234:5@s.whatsapp.net", "98765:5@lid", "1234:0@s.whatsapp.net", "555:2@hosted", "777:3@hosted.lid"}) {
    BinaryNode n{"device", {{"jid", jid}}, std::monostate{}};
    Bytes enc = encodeBinaryNode(n);
    EXPECT_NE(std::find(enc.begin(), enc.end(), Tags::AdJid), enc.end()) << jid;
    std::string back = decodeBinaryNode(enc).value().attrs.at("jid");
    // jidEncode drops a zero device, as in TS.
    if (std::string(jid) == "1234:0@s.whatsapp.net") {
      EXPECT_EQ(back, "1234@s.whatsapp.net");
    } else EXPECT_EQ(back, jid);
  }
}

TEST(Binary, GetBinaryNodeMessages) {
  proto::WebMessageInfo m;
  m.mutable_key()->set_id("ABC");
  m.mutable_key()->set_remotejid("1@s.whatsapp.net");
  const std::string raw = m.SerializeAsString();
  BinaryNode parent =
      wa::binary::node("ib", {},
                       std::vector<BinaryNode>{wa::binary::node("message", {}, wa::Bytes(raw.begin(), raw.end())),
                                               wa::binary::node("other", {}, wa::Bytes{1, 2}),
                                               wa::binary::node("message", {}, wa::Bytes(raw.begin(), raw.end()))});
  auto msgs = wa::binary::getBinaryNodeMessages(parent);
  ASSERT_EQ(msgs.size(), 2u);
  EXPECT_EQ(msgs[0].key().id(), "ABC");
  EXPECT_TRUE(wa::binary::getBinaryNodeMessages(wa::binary::node("x")).empty());
}

// parseInt / parseUint read like std::stoll and JS parseInt, without exceptions.
TEST(Common, ParseIntegers) {
  EXPECT_EQ(wa::parseInt("42"), 42);
  EXPECT_EQ(wa::parseInt("  -17"), -17);
  EXPECT_EQ(wa::parseInt("+8"), 8);
  EXPECT_EQ(wa::parseInt("12px"), 12);  // stops at the first non-digit
  EXPECT_EQ(wa::parseInt("1700000000"), 1700000000);
  EXPECT_EQ(wa::parseInt("-9223372036854775808"), INT64_MIN);
  EXPECT_EQ(wa::parseInt("9223372036854775807"), INT64_MAX);
  EXPECT_FALSE(wa::parseInt("9223372036854775808"));  // overflow
  EXPECT_FALSE(wa::parseInt(""));
  EXPECT_FALSE(wa::parseInt("abc"));
  EXPECT_FALSE(wa::parseInt("-"));
  EXPECT_EQ(wa::parseInt("ff", 16), 255);
  EXPECT_EQ(wa::parseUint("18446744073709551615"), UINT64_MAX);
  EXPECT_FALSE(wa::parseUint("-1"));            // std::stoull would wrap around
  EXPECT_EQ(wa::parseUint("1a;ext", 16), 26u);  // chunk-size lines
}

// Wire data is untrusted: a cut frame is an error value, not an exception.
TEST(Binary, TruncatedNodeIsAnError) {
  const BinaryNode n{"iq", {{"to", "@s.whatsapp.net"}, {"id", "abc123"}}, Bytes{1, 2, 3, 4}};
  Bytes wire = encodeBinaryNode(n);
  ASSERT_GT(wire.size(), 2u);
  wire.pop_back();
  auto r = decodeBinaryNode(wire);
  ASSERT_FALSE(r);
  EXPECT_EQ(r.error().statusCode, 400);
  EXPECT_FALSE(decodeBinaryNode(Bytes{}));
}
