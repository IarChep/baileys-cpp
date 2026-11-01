// Decoder building blocks against the captured vectors: the Rust smpl_decode, smpl_pulse,
// smpl_pitch, smpl_gains, smpl_nrgres and param_decode_match tests.
#include <gtest/gtest.h>
#include <yyjson.h>

#include <cmath>
#include <cstring>
#include <functional>
#include <map>
#include <string>
#include <tuple>
#include <vector>

#include "fixtures.h"
#include "voip/mlow/excitation.h"
#include "voip/mlow/math.h"
#include "voip/mlow/packet.h"
#include "voip/mlow/params_codec.h"
#include "voip/mlow/postfilter.h"
#include "voip/mlow/synthesis.h"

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

namespace {

std::vector<float> floats(const Cbor& arr) {
  std::vector<float> out;
  for (const Cbor& v : arr.array()) out.push_back(static_cast<float>(v.number()));
  return out;
}

NoiseGenerator ngFrom(const Cbor& v) {
  NoiseGenerator ng;
  const auto f = [&](const char* k) { return static_cast<float>(v.at(k).number()); };
  const auto a = [&](const char* k) { return floats(v.at(k)); };
  ng.envSmth = f("env_smth");
  ng.envLast = f("env_last");
  const auto uv = a("out_state_uv"), vv = a("out_state_v"), cs = a("corr_smth"), ss = a("shape_state");
  ng.outStateUv = {uv[0], uv[1]};
  ng.outStateV = {vv[0], vv[1]};
  ng.corrSmth = {cs[0], cs[1], cs[2]};
  ng.shapeState = {ss[0], ss[1]};
  ng.prevVoiced = v.at("prev_voiced").integer() != 0;
  ng.sinceUnvoiced = static_cast<int>(v.at("since_unvoiced").integer());
  ng.randSeed = static_cast<int32_t>(v.at("rand_seed").integer());
  return ng;
}

// smpl_gennoise.rs check_gennoise: the seed bit-exact, the rest within 1e-6.
void checkGenNoise(const Cbor& recs) {
  std::vector<float> fcbgainsUv;
  for (int ix = 0; ix <= 90; ++ix)
    fcbgainsUv.push_back(wa::voip::mlow::m::powf(10.0f, 0.05f * (static_cast<float>(ix) - 90.0f)));
  int voicedN = 0, uv0 = 0, uvp = 0;
  for (const Cbor& rec : recs.array()) {
    const bool voiced = rec.at("voiced").integer() == 1;
    const auto exc = floats(rec.at("exc_pre")), lsf = floats(rec.at("lsf")), want = floats(rec.at("noise"));
    const int np = static_cast<int>(rec.at("sf_pulses").integer());
    NoiseGenerator ng = ngFrom(rec.at("ng_in"));
    const NoiseGenerator wantNg = ngFrom(rec.at("ng_out"));
    std::array<float, kNoiseMaxSfLen> noise{};
    genNoise(ng, exc, 80, voiced, np, static_cast<float>(rec.at("nrgres").number()),
             static_cast<int>(rec.at("fcbg_idx").integer()), lsf, static_cast<float>(rec.at("norm_br").number()),
             fcbgainsUv, noise);
    ASSERT_EQ(ng.randSeed, static_cast<int32_t>(rec.at("seed_out").integer()));
    ASSERT_EQ(ng.randSeed, wantNg.randSeed);
    for (size_t i = 0; i < 80; ++i) ASSERT_NEAR(noise[i], want[i], 1e-6) << i << " voiced=" << voiced;
    ASSERT_NEAR(ng.envLast, wantNg.envLast, 1e-6);
    for (size_t k = 0; k < 2; ++k) {
      ASSERT_NEAR(ng.outStateUv[k], wantNg.outStateUv[k], 1e-6);
      ASSERT_NEAR(ng.outStateV[k], wantNg.outStateV[k], 1e-6);
    }
    (voiced ? voicedN : np == 0 ? uv0 : uvp)++;
  }
  EXPECT_TRUE(voicedN > 0 && uv0 > 0 && uvp > 0);
}

// smpl_celpdec.rs check_excitation: the pre-noise excitation per subframe, within 2e-5.
void checkExcitation(const Cbor& recs, const char* framesName, bool includeInactive) {
  std::map<std::tuple<int64_t, int64_t, int64_t>, const Cbor*> ref;
  for (const Cbor& c : recs.array())
    ref[{c.at("packet").integer(), c.at("frame").integer(), c.at("sf").integer()}] = &c;
  const auto doc = fixtures::loadJson(framesName);
  LsfState lstate;
  auto celp = std::make_unique<CelpDecState>();
  std::vector<float> prevNlsf;
  int uvOk = 0, vOk = 0;
  size_t packet, n;
  yyjson_val* hex;
  yyjson_arr_foreach(yyjson_doc_get_root(doc.get()), packet, n, hex) {
    const auto frame = fixtures::unhex(yyjson_get_str(hex));
    if (frame.empty()) continue;
    const Toc toc = parseToc(frame[0]);
    if (toc.stdOpus || toc.sid || (!includeInactive && !toc.active)) continue;
    const int config = frame[0] >> 2 & 1;
    const bool lowRate = (frame[0] >> 2 & 1) != 0;
    RangeDecoder dec{std::span(frame).subspan(1)};
    for (int f = 0; f < 3; ++f) {
      const LsfIndices lsf = decodeLsf(dec, lstate, config, f, toc.active);
      const PulseResult pulses = decodePulses(dec, 320, 4, toc.active ? 1 : 0, config, lsf.stage1);
      CelpDecParams params;
      params.voiced = lsf.stage1 == 1;
      params.sfPulses = pulses.subfr;
      for (const int c : pulses.subfr) params.totalPulses += c;
      if (params.voiced) {
        const PitchResult pr = decodePitch(dec, lstate, 320, 4, config, pulses.subfr);
        for (size_t b = 0; b < 8; ++b)
          params.blockLags[b] = static_cast<float>(std::fmin(pr.blockLags[b] * 0.5 + 32.0, 320.0));
        for (size_t sf = 0; sf < 4; ++sf) {
          params.acbgIdx[sf] = pr.gainIdx[sf];
          params.fcbgIdx[sf] = std::max(pr.filtIdx[sf], 0);
        }
      } else {
        const GainResult g = decodeGains(dec, 4, pulses.subfr);
        params.nrgresDbqQ14 = g.gainQ;
        params.fcbgIdx = g.nrgRes;
      }
      const Nlsf nlsf = reconstructNlsf(lsf.stage1, config, lsf.grid, lsf.stage2, prevNlsf);
      std::array<float, kIntfLen> sig{};
      celp->synthFrame(nlsf, lsf.extra, pulses.pulses, params, lowRate, 320, sig);
      prevNlsf.assign(nlsf.begin(), nlsf.end());
      for (int sf = 0; sf < 4; ++sf) {
        const auto it = ref.find({static_cast<int64_t>(packet), f, sf});
        if (it == ref.end()) continue;
        const Cbor& c = *it->second;
        if (params.voiced) {
          const auto clags = floats(c.at("lags"));
          ASSERT_EQ(params.blockLags[static_cast<size_t>(2 * sf)], clags[0]) << packet << "/" << f << "/" << sf;
          ASSERT_EQ(params.blockLags[static_cast<size_t>(2 * sf + 1)], clags[1]);
        }
        std::array<float, kSubfrLen> cexc{};
        for (const Cbor& pair : c.at("nz").array())
          cexc.at(static_cast<size_t>(pair[0].integer())) = static_cast<float>(pair[1].number());
        for (size_t i = 0; i < kSubfrLen; ++i)
          ASSERT_NEAR(celp->excPre()[static_cast<size_t>(sf) * kSubfrLen + i], cexc[i], 2e-5)
              << packet << "/" << f << "/" << sf << "/" << i;
        (params.voiced ? vOk : uvOk)++;
      }
    }
  }
  EXPECT_GT(uvOk + vOk, 0);
}

struct RawReader {
  std::vector<uint8_t> b;
  size_t o = 0;
  float f() {
    float v;
    std::memcpy(&v, &b.at(o), 4);
    o += 4;
    return v;
  }
  int32_t i() {
    int32_t v;
    std::memcpy(&v, &b.at(o), 4);
    o += 4;
    return v;
  }
  template <size_t N>
  void fill(std::array<float, N>& a) {
    for (float& v : a) v = f();
  }
};

RawReader raw(const char* name) { return {fixtures::zstdDecompress(fixtures::readFile(*fixtures::path(name)))}; }

}  // namespace

TEST(MlowExc, GenNoiseVectors) {
  MLOW_NEED_FIXTURE("gennoise_vectors.cbor.zst");
  checkGenNoise(fixtures::loadCbor("gennoise_vectors.cbor.zst"));
}

TEST(MlowExc, GenNoiseMatchesWasm) {
  MLOW_NEED_FIXTURE("wasm_gennoise.cbor.zst");
  const Cbor recs = fixtures::loadCbor("wasm_gennoise.cbor.zst");
  ASSERT_EQ(recs.size(), 1320u);
  checkGenNoise(recs);
}

TEST(MlowExc, CelpDecMatchesC) {
  MLOW_NEED_FIXTURE("exc_pre_lags.cbor.zst");
  checkExcitation(fixtures::loadCbor("exc_pre_lags.cbor.zst"), "inbound_capture_frames.json", false);
}

TEST(MlowExc, CelpDecMatchesWasm) {
  MLOW_NEED_FIXTURE("wasm_gennoise.cbor.zst");
  checkExcitation(fixtures::loadCbor("wasm_gennoise.cbor.zst"), "wasm_derived_frames.json", true);
}

// The reference was built with -ffast-math: within one i16 step (smpl_harmcomb.rs explains).
TEST(MlowPost, HpPostfilterVectors) {
  MLOW_NEED_FIXTURE("hp_postfilter_vectors.raw.zst");
  RawReader r = raw("hp_postfilter_vectors.raw.zst");
  const int count = r.i();
  ASSERT_GT(count, 0);
  float worst = 0;
  for (int k = 0; k < count; ++k) {
    r.i(), r.i();
    std::array<float, 8> lags{};
    r.fill(lags);
    HpPostfilterState st;
    st.stateLoEmph1 = r.f();
    st.stateLoEmph2 = r.f();
    r.fill(st.stateHp);
    st.lagOld = r.f();
    r.fill(st.xOld);
    r.fill(st.coefMa);
    r.fill(st.coefAr);
    std::array<float, kPostfFrameLen> pre{}, post{}, out{};
    r.fill(pre);
    r.fill(post);
    float lag = 0;
    if (lags[0] > 0.0f) {
      float sl = 0, sll = 0;
      for (const float l : lags) sl += l, sll += l * l;
      lag = sll / sl;
    }
    hpPostfilter(st, pre, lag, out);
    for (size_t i = 0; i < out.size(); ++i) worst = std::max(worst, std::fabs(out[i] - post[i]));
  }
  EXPECT_LT(worst, 1.0f / 32768.0f);
}

TEST(MlowPost, HpPostfilterMatchesWasm) {
  MLOW_NEED_FIXTURE("wasm_hp_postfilter.cbor.zst");
  const Cbor recs = fixtures::loadCbor("wasm_hp_postfilter.cbor.zst");
  ASSERT_EQ(recs.size(), 330u);
  for (const Cbor& r : recs.array()) {
    const auto in = floats(r.at("state_in"));
    HpPostfilterState st;
    st.stateLoEmph1 = in[0];
    st.stateLoEmph2 = in[1];
    std::copy_n(in.begin() + 2, 4, st.stateHp.begin());
    st.lagOld = in[6];
    std::copy_n(in.begin() + 7, 320, st.xOld.begin());
    std::copy_n(in.begin() + 327, 3, st.coefMa.begin());
    std::copy_n(in.begin() + 330, 3, st.coefAr.begin());
    const auto input = floats(r.at("input"));
    std::array<float, kPostfFrameLen> out{};
    hpPostfilter(st, input, static_cast<float>(r.at("lag").number()), out);
    std::vector<float> next = {st.stateLoEmph1, st.stateLoEmph2};
    next.insert(next.end(), st.stateHp.begin(), st.stateHp.end());
    next.push_back(st.lagOld);
    next.insert(next.end(), st.xOld.begin(), st.xOld.end());
    next.insert(next.end(), st.coefMa.begin(), st.coefMa.end());
    next.insert(next.end(), st.coefAr.begin(), st.coefAr.end());
    const auto wantState = floats(r.at("state_out")), wantOut = floats(r.at("output"));
    for (size_t i = 0; i < next.size(); ++i) ASSERT_NEAR(next[i], wantState[i], 1.0 / 32768.0) << i;
    for (size_t i = 0; i < out.size(); ++i) ASSERT_NEAR(out[i], wantOut[i], 1.0 / 32768.0) << i;
  }
}

TEST(MlowPost, HarmPostfilterVectors) {
  MLOW_NEED_FIXTURE("harm_postfilter_vectors.raw.zst");
  RawReader r = raw("harm_postfilter_vectors.raw.zst");
  const int count = r.i();
  auto st = std::make_unique<HarmPostfilterState>();
  float worst = 0, worstSteady = 0;
  for (int k = 0; k < count; ++k) {
    r.i();
    const auto plen = static_cast<size_t>(r.i()), nlags = static_cast<size_t>(r.i());
    const float nbr = r.f();
    std::vector<float> lags(nlags), in(plen), want(plen);
    for (float& v : lags) v = r.f();
    for (float& v : in) v = r.f();
    for (float& v : want) v = r.f();
    const bool transition = lags[0] == 0.0f;
    harmPostfilter(*st, in, lags, nbr, {.feedback = 0.4734f, .strength = 0.6438f});  // the C corpus' older tuning
    for (size_t i = 0; i < plen; ++i) {
      const float d = std::fabs(in[i] - want[i]);
      worst = std::max(worst, d);
      if (!(transition && i < kTotPostfiltDelay)) worstSteady = std::max(worstSteady, d);
    }
  }
  EXPECT_LT(worstSteady, 1.0f / 32768.0f);
  EXPECT_LT(worst, 6.0e-4f);
}

TEST(MlowPost, HarmPostfilterMatchesWasm) {
  MLOW_NEED_FIXTURE("wasm_harm_postfilter.cbor.zst");
  const Cbor recs = fixtures::loadCbor("wasm_harm_postfilter.cbor.zst");
  ASSERT_EQ(recs.size(), 110u);
  for (const Cbor& r : recs.array()) {
    const auto init = floats(r.at("state_in"));
    auto st = std::make_unique<HarmPostfilterState>();
    std::copy_n(init.begin(), 16, st->state1.begin());
    std::copy_n(init.begin() + 16, 17, st->lpcoefs.begin());
    std::copy_n(init.begin() + 33, 2280, st->stateComb.begin());
    st->prevLag = static_cast<int>(init[2313]);
    st->prevDidFilter = static_cast<int>(init[2314]);
    auto out = floats(r.at("input"));
    harmPostfilter(*st, out, floats(r.at("lags")), static_cast<float>(r.at("norm_br").number()));
    const auto want = floats(r.at("state_out"));
    EXPECT_EQ(st->prevLag, static_cast<int>(want[2313]));
    EXPECT_EQ(st->prevDidFilter, static_cast<int>(want[2314]));
    std::vector<float> got(st->state1.begin(), st->state1.end());
    got.insert(got.end(), st->lpcoefs.begin(), st->lpcoefs.end());
    got.insert(got.end(), st->stateComb.begin(), st->stateComb.end());
    for (size_t i = 0; i < got.size(); ++i) ASSERT_NEAR(got[i], want[i], 6e-4) << i;
    const auto wantOut = floats(r.at("output"));
    for (size_t i = 0; i < out.size(); ++i) ASSERT_NEAR(out[i], wantOut[i], 6e-4) << i;
  }
}
