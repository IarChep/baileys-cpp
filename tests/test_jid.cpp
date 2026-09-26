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

TEST(Jid, DecodeDomainTypes) {
  EXPECT_EQ(jidDecode("1:2@lid").domainType, kLid);
  EXPECT_EQ(jidDecode("1@hosted").domainType, kHosted);
  EXPECT_EQ(jidDecode("1@hosted.lid").domainType, kHostedLid);
  EXPECT_EQ(jidDecode("1@s.whatsapp.net").domainType, kWhatsApp);
  EXPECT_FALSE(jidDecode("1@s.whatsapp.net").hasDevice);
  EXPECT_TRUE(jidDecode("1:0@s.whatsapp.net").hasDevice);
}

#include "baileys_compat.h"

// Baileys' names stay available as aliases of the kCamelCase constants.
TEST(Compat, BaileysConstantNames) {
  EXPECT_STREQ(wa::binary::S_WHATSAPP_NET, "@s.whatsapp.net");
  EXPECT_STREQ(wa::binary::PSA_WID, wa::binary::kPsaWid);
  EXPECT_EQ(wa::binary::LID, wa::binary::kLid);
  EXPECT_EQ(wa::socket::INITIAL_PREKEY_COUNT, 812u);
  EXPECT_STREQ(wa::utils::DEFAULT_ORIGIN, "https://web.whatsapp.com");
  EXPECT_EQ(wa::utils::MAX_SYNC_ATTEMPTS, wa::utils::kMaxSyncAttempts);
}
