// Decoder building blocks against the captured vectors: the Rust smpl_decode, smpl_pulse,
// smpl_pitch, smpl_gains, smpl_nrgres and param_decode_match tests.
#include <gtest/gtest.h>
#include <yyjson.h>

#include <functional>
#include <string>
#include <vector>

#include "fixtures.h"
#include "voip/mlow/packet.h"
#include "voip/mlow/params_codec.h"

using namespace wa::voip::mlow;
using namespace wa::voip::mlow::test;

namespace {

std::vector<int> ints(yyjson_val* arr) {
  std::vector<int> out;
  size_t i, n;
  yyjson_val* v;
  yyjson_arr_foreach(arr, i, n, v) out.push_back(static_cast<int>(yyjson_get_sint(v)));
  return out;
}
std::vector<int> ints(const Cbor& arr) {
  std::vector<int> out;
  for (const Cbor& v : arr.array()) out.push_back(static_cast<int>(v.integer()));
  return out;
}
template <size_t N>
std::vector<int> vec(const std::array<int, N>& a) {
  return {a.begin(), a.end()};
}
int num(yyjson_val* rec, const char* k) { return static_cast<int>(yyjson_get_sint(yyjson_obj_get(rec, k))); }

// Every record of a JSON array fixture.
void forEachRecord(const char* name, const std::function<void(yyjson_val*)>& f) {
  const auto doc = fixtures::loadJson(name);
  yyjson_val* arr = yyjson_doc_get_root(doc.get());
  ASSERT_GT(yyjson_arr_size(arr), 0u);
  size_t i, n;
  yyjson_val* rec;
  yyjson_arr_foreach(arr, i, n, rec) f(rec);
}

std::vector<uint8_t> frameOf(yyjson_val* rec) { return fixtures::unhex(yyjson_get_str(yyjson_obj_get(rec, "frame"))); }

}  // namespace

// The first internal frame's LSF (the range coder at the body start) over every active frame.
TEST(MlowParams, LsfVectors) {
  MLOW_NEED_FIXTURE("lsf_vectors.json");
  forEachRecord("lsf_vectors.json", [](yyjson_val* rec) {
    const auto frame = frameOf(rec);
    LsfState st;
    RangeDecoder dec{std::span(frame).subspan(1)};
    const LsfIndices idx = decodeLsf(dec, st, 0, 0, true);
    EXPECT_EQ(idx.stage1, num(rec, "stage1"));
    EXPECT_EQ(idx.grid, num(rec, "grid"));
    EXPECT_EQ(idx.extra, num(rec, "extra"));
    EXPECT_EQ(vec(idx.stage2), ints(yyjson_obj_get(rec, "stage2")));
    EXPECT_EQ(dec.err(), 0);
  });
}

TEST(MlowParams, PulseVectors) {
  MLOW_NEED_FIXTURE("pulse_vectors.cbor.zst");
  const Cbor recs = fixtures::loadCbor("pulse_vectors.cbor.zst");
  ASSERT_GT(recs.size(), 0u);
  for (const Cbor& rec : recs.array()) {
    const auto frame = fixtures::unhex(rec.at("frame").text());
    LsfState st;
    RangeDecoder dec{std::span(frame).subspan(1)};
    const LsfIndices lsf = decodeLsf(dec, st, 0, 0, true);
    const PulseResult pr = decodePulses(dec, 320, 4, 1, 0, lsf.stage1);
    EXPECT_EQ(vec(pr.subfr), ints(rec.at("subfr")));
    std::array<int32_t, kMaxFrameLen> want{};
    for (const Cbor& p : rec.at("pulses").array())
      want.at(static_cast<size_t>(p.at("pos").integer())) = static_cast<int32_t>(p.at("val").integer());
    EXPECT_EQ(pr.pulses, want);
  }
}

TEST(MlowParams, PitchVectors) {
  MLOW_NEED_FIXTURE("pitch_vectors.json");
  forEachRecord("pitch_vectors.json", [](yyjson_val* rec) {
    const auto frame = frameOf(rec);
    LsfState st;
    RangeDecoder dec{std::span(frame).subspan(1)};
    const LsfIndices lsf = decodeLsf(dec, st, 0, 0, true);
    const PulseResult pulses = decodePulses(dec, 320, 4, 1, 0, lsf.stage1);
    const PitchResult pr = decodePitch(dec, st, 320, 4, 0, pulses.subfr);
    EXPECT_EQ(pr.lag, num(rec, "lag"));
    EXPECT_EQ(pr.contour, num(rec, "contour"));
    EXPECT_EQ(vec(pr.gainIdx), ints(yyjson_obj_get(rec, "gain_idx")));
    EXPECT_EQ(vec(pr.filtIdx), ints(yyjson_obj_get(rec, "filt_idx")));
    EXPECT_EQ(vec(pr.intLagQ6), ints(yyjson_obj_get(rec, "int_lag_q6")));
    EXPECT_EQ(dec.err(), 0);
  });
}

// Gains force-run on each frame's post-pulse state: not really gains, but deterministic.
TEST(MlowParams, GainsVectors) {
  MLOW_NEED_FIXTURE("gains_vectors.json");
  forEachRecord("gains_vectors.json", [](yyjson_val* rec) {
    const auto frame = frameOf(rec);
    LsfState st;
    RangeDecoder dec{std::span(frame).subspan(1)};
    const LsfIndices lsf = decodeLsf(dec, st, 0, 0, true);
    const PulseResult pulses = decodePulses(dec, 320, 4, 1, 0, lsf.stage1);
    const GainResult g = decodeGains(dec, 4, pulses.subfr);
    EXPECT_EQ(vec(g.gainQ), ints(yyjson_obj_get(rec, "gain_q")));
    EXPECT_EQ(vec(g.nrgRes), ints(yyjson_obj_get(rec, "nrg_res")));
  });
}

TEST(MlowParams, NrgResReconstructionMatchesCDump) {
  EXPECT_EQ(nrgResDbqFromIndices(0, 8), (std::array<int, 4>{-1390064, -1392336, -1394000, -1394176}));
}

TEST(MlowParams, NrgResQuantThenReconstructConsistent) {
  const NrgResQuant q = quantNrgRes4({0.01f, 0.02f, 0.005f, 0.03f});
  EXPECT_EQ(q.dbqQ14, nrgResDbqFromIndices(q.frameQi, q.shapeQi));
}

// Every wire parameter and the entropy-coder words after each internal frame, against the
// shipped WASM (param_decode_match.rs all_wire_parameters_match_shipped_wasm).
TEST(MlowParams, DecodeMatchesWasmParams) {
  MLOW_NEED_FIXTURE("wasm_params.cbor.zst");
  const auto doc = fixtures::loadJson("wasm_derived_frames.json");
  yyjson_val* frames = yyjson_doc_get_root(doc.get());
  const Cbor records = fixtures::loadCbor("wasm_params.cbor.zst");
  ASSERT_EQ(records.size(), yyjson_arr_size(frames) * 3);
  LsfState state;
  int voiced = 0, unvoiced = 0;
  size_t packet, n;
  yyjson_val* hex;
  yyjson_arr_foreach(frames, packet, n, hex) {
    const auto frame = fixtures::unhex(yyjson_get_str(hex));
    const Toc toc = parseToc(frame[0]);
    RangeDecoder dec{std::span(frame).subspan(1)};
    for (int internal = 0; internal < 3; ++internal) {
      const Cbor& r = records[packet * 3 + static_cast<size_t>(internal)];
      const std::string where = std::to_string(packet) + "/" + std::to_string(internal);
      ASSERT_EQ(r.at("len").integer(), 320);
      ASSERT_EQ(r.at("subframes").integer(), 4);
      ASSERT_EQ(r.at("frame").integer(), internal);
      ASSERT_EQ(r.at("cav").integer() != 0, toc.active);
      const LsfIndices lsf = decodeLsf(dec, state, 0, internal, toc.active);
      EXPECT_EQ(lsf.stage1, r.at("voiced").integer()) << where;
      std::vector<int> indices = {lsf.grid};
      indices.insert(indices.end(), lsf.stage2.begin(), lsf.stage2.end());
      EXPECT_EQ(indices, ints(r.at("lsf"))) << where;
      EXPECT_EQ(lsf.extra, r.at("interp").integer()) << where;
      const PulseResult pulses = decodePulses(dec, 320, 4, toc.active ? 1 : 0, 0, lsf.stage1);
      EXPECT_EQ(std::vector<int>(pulses.pulses.begin(), pulses.pulses.end()), ints(r.at("pulses"))) << where;
      EXPECT_EQ(vec(pulses.subfr), ints(r.at("sf_pulses"))) << where;
      std::array<int, 4> fcbg{};
      if (lsf.stage1 == 1) {
        ++voiced;
        const PitchResult pitch = decodePitch(dec, state, 320, 4, 0, pulses.subfr);
        EXPECT_EQ(vec(pitch.gainIdx), ints(r.at("acbg"))) << where;
        EXPECT_EQ(vec(pitch.blockLags), ints(r.at("lags"))) << where;
        EXPECT_EQ(pitch.contour, r.at("contour").integer()) << where;
        fcbg = pitch.filtIdx;
      } else {
        ++unvoiced;
        const GainResult gains = decodeGains(dec, 4, pulses.subfr);
        EXPECT_EQ(vec(gains.gainQ), ints(r.at("energy_q14"))) << where;
        fcbg = gains.nrgRes;
      }
      const auto want = ints(r.at("fcbg"));
      for (size_t sf = 0; sf < want.size(); ++sf)
        if (pulses.subfr[sf] > 0) EXPECT_EQ(fcbg[sf], want[sf]) << where << "/" << sf;
      std::vector<uint32_t> range;
      for (const Cbor& w : r.at("range").array()) range.push_back(static_cast<uint32_t>(w.integer()));
      const auto state11 = dec.oracleState();
      EXPECT_EQ(std::vector<uint32_t>(state11.begin(), state11.end()), range) << where << ": entropy context";
    }
  }
  EXPECT_GT(voiced, 0);
  EXPECT_GT(unvoiced, 0);
}
