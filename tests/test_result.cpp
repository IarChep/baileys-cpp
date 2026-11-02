// wa::Result and its helpers (src/wa_error.h): expected errors travel as values.
#include <gtest/gtest.h>

#include <string>

#include "wa_error.h"

namespace {

using wa::Result;
using wa::WaError;

Result<int> parsePositive(int x) {
  if (x <= 0) return wa::fail("not positive", 400, "x");
  return x;
}

Result<int> doubled(int x) {
  WA_TRY(v, parsePositive(x));
  return v * 2;
}

Result<void> check(int x) {
  if (x == 0) return wa::fail("zero", 409);
  return {};
}

Result<std::string> checked(int x) {
  WA_TRY_VOID(check(x));
  return std::string("ok");
}

}  // namespace

TEST(Result, TryPropagatesError) {
  EXPECT_EQ(doubled(21).value(), 42);
  auto r = doubled(-1);
  ASSERT_FALSE(r);
  EXPECT_EQ(r.error().statusCode, 400);
  EXPECT_STREQ(r.error().what(), "not positive");
}

TEST(Result, TryVoid) {
  EXPECT_EQ(checked(1).value(), "ok");
  auto r = checked(0);
  ASSERT_FALSE(r);
  EXPECT_EQ(r.error().statusCode, 409);
}

TEST(Result, OrThrowThrowsTheWaError) {
  EXPECT_EQ(wa::orThrow(parsePositive(3)), 3);
  try {
    (void)wa::orThrow(parsePositive(0));
    FAIL() << "no throw";
  } catch (const WaError& e) {
    EXPECT_EQ(e.statusCode, 400);
  }
  EXPECT_THROW(wa::orThrow(check(0)), WaError);
  EXPECT_NO_THROW(wa::orThrow(check(1)));
}

TEST(Result, FailKeepsData) {
  auto r = parsePositive(-5);
  ASSERT_FALSE(r);
  EXPECT_EQ(r.error().data, "x");
}
