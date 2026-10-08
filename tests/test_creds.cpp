#include <gtest/gtest.h>
#include <cstdio>
#include <filesystem>
#include "auth/creds.h"
using namespace wa::auth;

TEST(Creds, InitShape) {
  AuthCreds c = initAuthCreds();
  EXPECT_EQ(c.noiseKey.pub.size(), 32u);
  EXPECT_EQ(c.signedIdentityKey.pub.size(), 32u);
  EXPECT_EQ(c.signedPreKey.signature.size(), 64u);
  EXPECT_LT(c.registrationId, 16384u);
  EXPECT_FALSE(c.registered);
  EXPECT_FALSE(c.me.has_value());
}

TEST(Creds, SaveLoadRoundTrip) {
  AuthCreds c = initAuthCreds();
  c.me = Me{.id = "12345@s.whatsapp.net", .lid = std::string("12345@lid"), .name = std::string("Tester")};
  c.registered = true;
  const std::string path = (std::filesystem::temp_directory_path() / "wa_creds_test.json").string();
  saveCreds(path, c);
  auto loaded = loadCreds(path);
  ASSERT_TRUE(loaded.has_value());
  EXPECT_EQ(loaded->noiseKey.priv, c.noiseKey.priv);
  EXPECT_EQ(loaded->signedPreKey.signature, c.signedPreKey.signature);
  EXPECT_EQ(loaded->registrationId, c.registrationId);
  EXPECT_EQ(loaded->advSecretKey, c.advSecretKey);
  ASSERT_TRUE(loaded->me.has_value());
  EXPECT_EQ(loaded->me->id, "12345@s.whatsapp.net");
  EXPECT_TRUE(loaded->registered);
#ifndef _WIN32  // Windows: the file inherits its folder's ACL; there are no mode bits to check.
  // Verify owner-only permissions (no group/other bits).
  auto perms = std::filesystem::status(path).permissions();
  EXPECT_EQ(perms & std::filesystem::perms::group_all, std::filesystem::perms::none);
  EXPECT_EQ(perms & std::filesystem::perms::others_all, std::filesystem::perms::none);
#endif
  std::remove(path.c_str());
}

TEST(Creds, LoadMissingReturnsNullopt) { EXPECT_FALSE(loadCreds((std::filesystem::temp_directory_path() / "does_not_exist_wa.json").string()).has_value()); }
