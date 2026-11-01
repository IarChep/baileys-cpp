// The expanded tables: tables.inc is written at build time by tables/gen_tables.cpp.
#include "voip/mlow/tables.h"

namespace wa::voip::mlow::tables {
namespace {
#include "tables.inc"
}  // namespace

const Lsf& lsf() noexcept { return kLsf; }
const Pitch& pitch() noexcept { return kPitch; }
const Cc& cc() noexcept { return kCc; }
std::span<const MemRegion> mem() noexcept { return kMem; }

}  // namespace wa::voip::mlow::tables
