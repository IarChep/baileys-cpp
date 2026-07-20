#include <gtest/gtest.h>
#include "auth/validate_connection.h"
#include "auth/creds.h"
using namespace wa::auth;

TEST(Validate, QrStringFormat) {
  EXPECT_EQ(
    buildPairingQRData("REF", "NKEY", "IKEY", "ADV", "1"),
    "https://wa.me/settings/linked_devices#REF,NKEY,IKEY,ADV,1");
}

TEST(Validate, RegistrationNodeHasPairingData) {
  AuthCreds c = initAuthCreds();
  Config cfg;
  proto::ClientPayload p = generateRegistrationNode(c, cfg);
  ASSERT_TRUE(p.has_devicepairingdata());
  EXPECT_EQ(p.devicepairingdata().eident().size(), 32u);   // signedIdentityKey.public
  EXPECT_EQ(p.devicepairingdata().ekeytype(), std::string(1, '\x05'));
  EXPECT_FALSE(p.devicepairingdata().buildhash().empty());  // md5 of version
}

TEST(Validate, LoginNodeHasUsername) {
  proto::ClientPayload p = generateLoginNode("12345@s.whatsapp.net", Config{});
  EXPECT_EQ(p.username(), 12345u);
}
