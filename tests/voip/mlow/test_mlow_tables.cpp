// The build-time tables against the Rust expansion: digests of every table, in
// the Rust nesting order, taken from whatsapp-rust 0d1373a8's own builders (a
// scratch build of the harness printing them; ledger Task 3).
#include <gtest/gtest.h>

#include <bit>
#include <cstdint>
#include <span>
#include <type_traits>

#include "voip/mlow/tables.h"

using namespace wa::voip::mlow::tables;

namespace {

struct Fnv {
  uint64_t h = 0xcbf29ce484222325ull;
  void feed(uint64_t x) { h = (h ^ x) * 0x100000001b3ull; }
  template <class T>
  void all(const T& a) {  // every element of a (multi-dimensional) array, in memory order
    using E = std::remove_all_extents_t<T>;
    for (const E& x : std::span(reinterpret_cast<const E*>(&a), sizeof(T) / sizeof(E))) one(x);
  }
  template <class E>
  void each(std::span<const E> s) {
    for (const E& x : s) one(x);
  }
  template <class E>
  void one(E x) {
    if constexpr (std::is_same_v<E, float>) feed(std::bit_cast<uint32_t>(x));
    else feed(static_cast<uint64_t>(static_cast<int64_t>(x)));
  }
};

}  // namespace

TEST(MlowTables, LsfMatchesRust) {
  const Lsf& t = lsf();
  const uint64_t st1[2] = {0x2414e6046425fe92ull, 0xe4f1e61d01eb3727ull};
  for (int v = 0; v < 2; ++v) {
    Fnv h;
    h.all(t.cbhalf[v]), h.all(t.cInv[v]), h.all(t.bitsCond[v]), h.all(t.rotcond[v]), h.all(t.cbCinv[v]);
    h.all(t.we[v]), h.all(t.bits[v]), h.all(t.wie[v]);
    EXPECT_EQ(h.h, st1[v]) << "st1 " << v;
  }
  Fnv st2, cdf;
  for (int v = 0; v < 2; ++v)
    for (int lr = 0; lr < 2; ++lr)
      for (int c = 0; c < 17; ++c) {
        st2.all(t.numQlvls[v][lr][c]);
        for (int i = 0; i < 16; ++i) st2.each(t.levels(v, lr, c, i));
        for (int i = 0; i < 16; ++i) st2.each(t.levelBits(v, lr, c, i));
        for (int i = 0; i < 16; ++i) cdf.each(t.stage2(v, lr, c, i));
      }
  EXPECT_EQ(st2.h, 0x9977c072f519ab96ull);
  EXPECT_EQ(cdf.h, 0x29155fdfd9a1785aull);
  Fnv misc;
  misc.all(t.minQi), misc.all(t.maxQi), misc.all(t.qstep), misc.all(t.mean), misc.all(t.regCond);
  misc.all(t.minDist), misc.all(t.cmf), misc.all(t.cmfCond), misc.all(t.lsfSel), misc.all(t.lsfExtra);
  EXPECT_EQ(misc.h, 0x281c2757b2d629c8ull);

  // smpl_lsf_seed.rs lsf_seed_build_golden_checksums.
  EXPECT_EQ(std::bit_cast<uint32_t>(t.cbhalf[1][0][0]), 0x3d93b440u);
  EXPECT_EQ(std::bit_cast<uint32_t>(t.we[1][0][0][0]), 0x3e0ff885u);
  EXPECT_EQ(std::bit_cast<uint32_t>(t.wie[1][0][0][0]), 0x4062b10fu);
  EXPECT_EQ(std::bit_cast<uint32_t>(t.bits[1][0]), 0x40883c1du);
  EXPECT_EQ(t.numQlvls[1][0][0][0], 6);
  EXPECT_EQ(std::bit_cast<uint32_t>(t.levels(1, 0, 0, 0)[0]), 0xbf2c0e76u);
  const auto s = t.stage2(1, 0, 0, 0);
  EXPECT_EQ(std::vector<uint16_t>(s.begin(), s.end()), (std::vector<uint16_t>{0, 33, 140, 932, 6942, 28552, 32763}));
}

// smpl_pitch_enc.rs PitchTables::debug_checksum, pinned by pitch_seed_build_golden_checksum.
TEST(MlowTables, PitchMatchesRust) {
  const Pitch& t = pitch();
  Fnv h;
  for (int s = 0; s < kNumBlockSegs; ++s) {
    h.one(t.segLen[s]);
    h.each(std::span<const uint8_t>(t.segBlocks[s], t.segLen[s]));
    h.each(std::span<const uint8_t>(t.segLens[s], t.segLen[s]));
  }
  for (int tr = 0; tr < kNumBlockTracks; ++tr) h.all(t.track[tr]), h.one(t.meanblock[tr]), h.one(t.trackdeltas[tr]);
  h.all(t.blocksegs2idx), h.all(t.blocksegIdxCmf), h.all(t.deltaLagCmfs), h.all(t.blocksegsIx);
  h.all(t.firstblockRange), h.all(t.blockTransitionCmf);
  EXPECT_EQ(h.h, 0x21ce965d809c8048ull);
}

TEST(MlowTables, CcMatchesRust) {
  const Cc& t = cc();
  Fnv g;
  g.all(t.nrgresGain4), g.all(t.nrgresShape4), g.all(t.fcbgOffset), g.all(t.acbgainsHr), g.all(t.acbgainsLr);
  g.all(t.fcbgainsV), g.all(t.fcbgainsVDelta), g.all(t.acbgainsCbHrQ14), g.all(t.acbgainsCbLrQ14), g.all(t.gainRecon);
  g.feed(t.gainReconBase), g.feed(kGainReconLen);
  g.all(t.nPulsesBgn), g.all(t.nPulsesUv), g.all(t.nPulsesV);
  EXPECT_EQ(g.h, 0x04a191198266f5a4ull);
  Fnv split;
  for (int n = 1; n <= kSplitTables; ++n) split.feed(t.splitCmf(n).size()), split.each(t.splitCmf(n));
  EXPECT_EQ(split.h, 0x8b01c67143d88a2bull);
  EXPECT_TRUE(t.splitCmf(0).empty());
  EXPECT_TRUE(t.splitCmf(kSplitTables + 1).empty());
  Fnv runlen;
  for (int oct = 1; oct <= kRunlenTables; ++oct) {
    runlen.feed(static_cast<uint64_t>(oct * 8));
    for (int c = 1; c <= kMaxPulsesPerSf; ++c) runlen.each(t.runlenCmf(oct, c));
  }
  EXPECT_EQ(runlen.h, 0x0d48e2359e71db1full);
  EXPECT_TRUE(t.runlenCmf(0, 1).empty());
  EXPECT_TRUE(t.runlenCmf(kRunlenTables + 1, 1).empty());
  EXPECT_TRUE(t.runlenCmf(1, 0).empty());
  EXPECT_TRUE(t.runlenCmf(1, kMaxPulsesPerSf + 1).empty());
}

TEST(MlowTables, HeapWindowMatchesRust) {
  Fnv h;
  for (const MemRegion& r : mem()) h.feed(r.base), h.feed(r.data.size()), h.each(r.data);
  h.feed(kGPitch), h.feed(kGClk);
  EXPECT_EQ(h.h, 0xf146e4fe8a0f9ba6ull);
}
