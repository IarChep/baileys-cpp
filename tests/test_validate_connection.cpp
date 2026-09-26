#include <gtest/gtest.h>
#include "auth/creds.h"
#include "auth/validate_connection.h"
using namespace wa::auth;

TEST(Validate, QrStringFormat) {
  EXPECT_EQ(buildPairingQRData("REF", "NKEY", "IKEY", "ADV", "1"),
            "https://wa.me/settings/linked_devices#REF,NKEY,IKEY,ADV,1");
}

TEST(Validate, RegistrationNodeHasPairingData) {
  AuthCreds c = initAuthCreds();
  Config cfg;
  proto::ClientPayload p = generateRegistrationNode(c, cfg);
  ASSERT_TRUE(p.has_devicepairingdata());
  EXPECT_EQ(p.devicepairingdata().eident().size(), 32u);  // signedIdentityKey.public
  EXPECT_EQ(p.devicepairingdata().ekeytype(), std::string(1, '\x05'));
  EXPECT_FALSE(p.devicepairingdata().buildhash().empty());  // md5 of version
}

TEST(Validate, LoginNodeHasUsername) {
  proto::ClientPayload p = generateLoginNode("12345@s.whatsapp.net", Config{});
  EXPECT_EQ(p.username(), 12345u);
}

TEST(ValidateConnection, AndroidBrowserAndPushName) {
  wa::auth::Config cfg;
  cfg.browser = wa::auth::Browsers::android("Chrome");  // ["Chrome", "Android"]
  cfg.pushName = "Bot";
  const auto p = wa::auth::generateLoginNode("15551234567:3@s.whatsapp.net", cfg);
  EXPECT_EQ(p.useragent().platform(), proto::ClientPayload_UserAgent_Platform_ANDROID);
  EXPECT_FALSE(p.has_webinfo());
  EXPECT_EQ(p.pushname(), "Bot");
  cfg.browser = wa::auth::Browsers::macOS("Desktop");
  cfg.syncFullHistory = true;
  const auto d = wa::auth::generateLoginNode("15551234567:3@s.whatsapp.net", cfg);
  EXPECT_EQ(d.useragent().platform(), proto::ClientPayload_UserAgent_Platform_WEB);
  EXPECT_EQ(d.webinfo().websubplatform(), proto::ClientPayload_WebInfo_WebSubPlatform_DARWIN);
  EXPECT_EQ(wa::auth::getPlatformId("chrome"), "1");
  EXPECT_EQ(wa::auth::getPlatformId("Firefox"), "2");
  EXPECT_EQ(wa::auth::getPlatformId("nope"), "1");
}
