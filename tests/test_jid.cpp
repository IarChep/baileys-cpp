#include <gtest/gtest.h>
#include "binary/jid.h"
using namespace wa::binary;

TEST(Jid, EncodeUser) {
  EXPECT_EQ(jidEncode("12345", "s.whatsapp.net"), "12345@s.whatsapp.net");
}
TEST(Jid, EncodeWithDevice) {
  EXPECT_EQ(jidEncode("12345", "s.whatsapp.net", 3), "12345:3@s.whatsapp.net");
}
TEST(Jid, DecodeRoundTrip) {
  FullJid j = jidDecode("12345:3@s.whatsapp.net");
  EXPECT_EQ(j.user, "12345");
  EXPECT_EQ(j.server, "s.whatsapp.net");
  EXPECT_EQ(j.device, 3);
}
