// utils/wrapping.h under the integer sanitizers (this TU gets them, like
// src/sctp and src/voip): intended wrap-around must not be reported.
#include <gtest/gtest.h>

#include <cstdint>

#include "utils/wrapping.h"

using wa::utils::wrappingAdd;
using wa::utils::wrappingMul;
using wa::utils::wrappingSub;

TEST(Wrapping, Unsigned32WrapsSilently) {
  EXPECT_EQ(wrappingAdd(uint32_t{0xffffffff}, uint32_t{1}), 0u);
  EXPECT_EQ(wrappingSub(uint32_t{0}, uint32_t{1}), 0xffffffffu);
  EXPECT_EQ(wrappingMul(uint32_t{0x80000000}, uint32_t{2}), 0u);
}

TEST(Wrapping, Unsigned16WrapsWithoutImplicitTruncation) {
  EXPECT_EQ(wrappingAdd(uint16_t{0xffff}, uint16_t{2}), uint16_t{1});
  EXPECT_EQ(wrappingSub(uint16_t{0}, uint16_t{1}), uint16_t{0xffff});
}

TEST(Wrapping, Unsigned8And64) {
  EXPECT_EQ(wrappingAdd(uint8_t{0xff}, uint8_t{1}), uint8_t{0});
  EXPECT_EQ(wrappingSub(uint64_t{0}, uint64_t{1}), ~uint64_t{0});
}

TEST(Wrapping, IsConstexpr) {
  static_assert(wrappingAdd(uint32_t{0xffffffff}, uint32_t{2}) == 1u);
  static_assert(wrappingSub(uint16_t{1}, uint16_t{2}) == uint16_t{0xffff});
}
