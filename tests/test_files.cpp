// writeFileAtomic / readFile: the auth folder's only file I/O. What must hold
// on every platform: a second write replaces the first (Windows' rename does
// not), a folder name outside ASCII works (a narrow path on Windows goes
// through the ANSI code page), and a missing file reads as nullopt.
#include <gtest/gtest.h>

#include <filesystem>

#include "auth/keys.h"

namespace fs = std::filesystem;
using wa::auth::readFile;
using wa::auth::writeFileAtomic;

class Files : public ::testing::Test {
 protected:
  void SetUp() override {
    dir_ = fs::temp_directory_path() / fs::path(u8"baileys-тест-files");
    fs::remove_all(dir_);
    fs::create_directories(dir_);
  }
  void TearDown() override { fs::remove_all(dir_); }
  fs::path dir_;
};

TEST_F(Files, RoundTrip) {
  writeFileAtomic(dir_ / "a.json", "{\"x\":1}");
  EXPECT_EQ(readFile(dir_ / "a.json").value_or(""), "{\"x\":1}");
}

TEST_F(Files, SecondWriteReplacesFirst) {
  writeFileAtomic(dir_ / "a.json", "first, and longer");
  writeFileAtomic(dir_ / "a.json", "second");
  EXPECT_EQ(readFile(dir_ / "a.json").value_or(""), "second");
  EXPECT_FALSE(fs::exists(dir_ / "a.json.tmp"));
}

TEST_F(Files, MissingFileIsNullopt) { EXPECT_FALSE(readFile(dir_ / "none.json").has_value()); }

TEST_F(Files, EmptyFile) {
  writeFileAtomic(dir_ / "e", "", 0600, false);
  EXPECT_EQ(readFile(dir_ / "e").value_or("x"), "");
}
