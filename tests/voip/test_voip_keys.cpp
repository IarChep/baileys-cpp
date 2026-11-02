// VoIP key schedule against meowcaller's known-answer vectors
// (tests/voip/vectors/srtp_kats.json, see SOURCE.md there).
#include <gtest/gtest.h>

#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>

#include "common.h"
#include "crypto/cipher.h"
#include "json.h"
#include "voip/keys.h"

using namespace wa;
using namespace wa::voip;

namespace {

class Kats {
 public:
  Kats() : doc_(json::Doc::parse(read(WA_VOIP_VECTORS_DIR "/srtp_kats.json")).value()) {}
  [[nodiscard]] std::string str(std::string_view section, std::string_view key) const {
    return json::getString(json::require(json::require(doc_.root(), section).value(), key).value()).value();
  }
  [[nodiscard]] Bytes hex(std::string_view section, std::string_view key) const { return fromHex(str(section, key)); }
  [[nodiscard]] int64_t num(std::string_view section, std::string_view key) const {
    return json::getInt(json::require(json::require(doc_.root(), section).value(), key).value()).value();
  }

 private:
  static std::string read(const char* path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error(std::string("missing ") + path);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
  }
  json::Doc doc_;
};

template <size_t N>
Bytes bytes(const std::array<uint8_t, N>& a) {
  return Bytes(a.begin(), a.end());
}

}  // namespace

TEST(VoipKeys, E2eSrtpMatchesKat) {
  const Kats k;
  const Bytes callKey = k.hex("inputs", "callKey");
  const SrtpKeys peer = deriveE2eSrtpKeys(callKey, k.str("inputs", "peerLid"));
  EXPECT_EQ(bytes(peer.cipherKey), k.hex("e2e_srtp", "peer_cipherKey"));
  EXPECT_EQ(bytes(peer.salt), k.hex("e2e_srtp", "peer_salt"));
  EXPECT_EQ(bytes(peer.authKey), k.hex("e2e_srtp", "peer_authKey"));
  const SrtpKeys self = deriveE2eSrtpKeys(callKey, k.str("inputs", "selfLid"));
  EXPECT_EQ(bytes(self.cipherKey), k.hex("e2e_srtp", "self_cipherKey"));
  EXPECT_EQ(bytes(self.salt), k.hex("e2e_srtp", "self_salt"));
  EXPECT_EQ(bytes(self.authKey), k.hex("e2e_srtp", "self_authKey"));
}

TEST(VoipKeys, SrtcpKeysUseTheirOwnLabels) {
  const Kats k;
  const Bytes callKey = k.hex("inputs", "callKey");
  const std::string lid = k.str("inputs", "selfLid");
  const SrtpKeys rtp = deriveE2eSrtpKeys(callKey, lid);
  const SrtpKeys rtcp = deriveE2eSrtcpKeys(callKey, lid);
  EXPECT_NE(rtp.cipherKey, rtcp.cipherKey);
  EXPECT_NE(rtp.salt, rtcp.salt);
  EXPECT_NE(rtp.authKey, rtcp.authKey);
}

TEST(VoipKeys, RtpIvAndCipherMatchKat) {
  const Kats k;
  SrtpKeys keys{};
  const Bytes cipherKey = k.hex("e2e_srtp", "peer_cipherKey"), salt = k.hex("e2e_srtp", "peer_salt");
  std::copy(cipherKey.begin(), cipherKey.end(), keys.cipherKey.begin());
  std::copy(salt.begin(), salt.end(), keys.salt.begin());
  const auto ssrc = static_cast<uint32_t>(k.num("inputs", "ssrc"));
  const auto seq = static_cast<uint16_t>(k.num("inputs", "seq"));
  const auto roc = static_cast<uint32_t>(k.num("inputs", "roc"));
  EXPECT_EQ(bytes(e2eRtpIv(keys, ssrc, roc, seq)), k.hex("e2e_srtp", "rtpIv"));

  const Bytes payload = k.hex("inputs", "payload");
  Bytes data = payload;
  cryptPayload(keys, ssrc, seq, roc, data);
  EXPECT_EQ(data, k.hex("e2e_srtp", "cipher_out"));
  cryptPayload(keys, ssrc, seq, roc, data);
  EXPECT_EQ(data, payload);
}

TEST(VoipKeys, WarpTagMatchesKat) {
  const Kats k;
  const Bytes tag = bytes(warpTag(k.hex("e2e_srtp", "peer_authKey"), k.hex("inputs", "samplePacket"),
                                  static_cast<uint32_t>(k.num("inputs", "roc"))));
  EXPECT_EQ(tag, k.hex("e2e_srtp", "warp_mi_tag4"));
}

TEST(VoipKeys, SsrcMatchesKat) {
  const Kats k;
  const std::string callId = k.str("inputs", "callId"), peer = k.str("inputs", "peerLid");
  EXPECT_EQ(deriveSsrc(callId, peer, 0), static_cast<uint32_t>(k.num("voip_crypto", "ssrc_slot0")));
  EXPECT_EQ(deriveSsrc(callId, peer, 1), static_cast<uint32_t>(k.num("voip_crypto", "ssrc_slot1")));
  const auto all = deriveRelayStreamSsrcs(callId, peer);
  for (size_t i = 0; i < kRelayStreamSlots.size(); ++i)
    EXPECT_EQ(all[i], deriveSsrc(callId, peer, kRelayStreamSlots[i]));
}

TEST(VoipKeys, ParticipantIdRules) {
  EXPECT_EQ(participantId("12345@lid"), "12345:0@lid");
  EXPECT_EQ(participantId("12345:6@lid"), "12345:6@lid");
  EXPECT_EQ(participantId("12345@s.whatsapp.net"), "12345@s.whatsapp.net");
  EXPECT_EQ(participantId(" 12345@lid/resource "), "12345:0@lid");
  EXPECT_EQ(participantId("nodomain"), "nodomain");
}

TEST(VoipKeys, ShortCallKeyThrows) {
  const Bytes shortKey(31, 0x01);
  EXPECT_THROW((void)deriveE2eSrtpKeys(shortKey, "1@lid"), std::invalid_argument);
  EXPECT_THROW((void)deriveE2eSrtcpKeys(shortKey, "1@lid"), std::invalid_argument);
}

TEST(CipherVoip, HmacSha1Rfc2202Case1) {
  const Bytes key(20, 0x0b);
  const std::string data = "Hi There";
  const Bytes d(data.begin(), data.end());
  EXPECT_EQ(toHex(crypto::hmacSha1(key, {d})), "b617318655057264e28bc0b6fb378c8ef146be00");
  const Bytes hi(d.begin(), d.begin() + 3), rest(d.begin() + 3, d.end());
  EXPECT_EQ(crypto::hmacSha1(key, {hi, rest}), crypto::hmacSha1(key, {d}));  // parts are concatenated
}

TEST(CipherVoip, AesCtr128MatchesNistSp80038aF51) {
  // NIST SP 800-38A F.5.1 CTR-AES128.Encrypt, first block.
  const Bytes key = fromHex("2b7e151628aed2a6abf7158809cf4f3c");
  const Bytes iv = fromHex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
  const Bytes pt = fromHex("6bc1bee22e409f96e93d7e117393172a");
  EXPECT_EQ(toHex(crypto::aesCtr(pt, key, iv)), "874d6191b620e3261bef6864990db6ce");
}
