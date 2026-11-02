// STUN for the WhatsApp relay (tests/voip/vectors/stun_kats.json, see SOURCE.md there).
#include <gtest/gtest.h>

#include <fstream>
#include <sstream>
#include <string>

#include "common.h"
#include "crypto/cipher.h"
#include "json.h"
#include "voip/stun.h"

using namespace wa;
using namespace wa::voip;

namespace {

std::string kat(std::string_view key) {
  static const json::Doc doc = json::Doc::parse([] {
    std::ifstream in(WA_VOIP_VECTORS_DIR "/stun_kats.json", std::ios::binary);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
  }()).value();
  yyjson_val* v = json::require(json::require(doc.root(), "stun").value(), key).value();
  return yyjson_is_str(v) ? json::getString(v).value() : std::to_string(json::getInt(v).value());
}

std::array<uint8_t, 12> tx() {
  const Bytes b = fromHex(kat("tx"));
  std::array<uint8_t, 12> t{};
  std::copy(b.begin(), b.end(), t.begin());
  return t;
}

template <size_t N>
std::string hex(const std::array<uint8_t, N>& a) {
  return toHex(Bytes(a.begin(), a.end()));
}

constexpr uint32_t kRelayIp = 0x9df0e285;  // 157.240.226.133
const std::array<uint32_t, 9> kTemplateSsrcs{1170300490, 2781599269, 4281963094, 2798104311, 3731645995,
                                             1364979034, 2983933125, 4140589437, 2522729392};

}  // namespace

TEST(VoipStun, Crc32IsTheFingerprintCrc) {
  const std::string abc = "abc";
  EXPECT_EQ(std::to_string(stunCrc32(Bytes(abc.begin(), abc.end()))), kat("crc32_abc"));
}

TEST(VoipStun, MessageIntegrityAndFingerprintMatchKat) {
  const Bytes attrs = stunAttribute(kStunAttrRelayToken, fromHex(kat("relayToken")));
  EXPECT_EQ(toHex(attrs), kat("attr_token"));
  const Bytes key = fromHex(kat("miKey"));
  EXPECT_EQ(toHex(encodeStun(kStunAllocateRequest, tx(), attrs, key, false)), kat("minimalMi"));
  EXPECT_EQ(toHex(encodeStun(kStunAllocateRequest, tx(), attrs, key, true)), kat("withFp"));
}

TEST(VoipStun, XorEndpointMatchesKat) {
  const auto ep = xorRelayEndpoint(kRelayIp, 3478);
  EXPECT_EQ(hex(ep), kat("xorEndpoint"));
}

TEST(VoipStun, StreamDescriptorsReproduceTheCapturedTemplate) {
  const Bytes alloc = buildWasmAllocate(tx(), fromHex(kat("relayToken")), xorRelayEndpoint(kRelayIp, 3478),
                                        kTemplateSsrcs, fromHex(kat("miKey")));
  EXPECT_EQ(toHex(alloc), kat("wasmAllocate"));
}

TEST(VoipStun, ZeroSsrcsAreLeftOut) {
  std::array<uint32_t, 9> ssrcs{};
  ssrcs[0] = 5;
  EXPECT_EQ(toHex(wasmStreamDescriptors(ssrcs)), "0a021805");
}

TEST(VoipStun, PingMatchesKat) {
  EXPECT_EQ(hex(buildPing(tx())), kat("ping"));
  const auto ping = buildPing(tx());
  EXPECT_EQ(classify(ping), PacketKind::Stun);
}

TEST(VoipStun, BindingRequestAnsweredWithAuthenticatedSuccess) {
  const Bytes key = fromHex(kat("miKey"));
  const Bytes request = encodeStun(kStunBindingRequest, tx(), {}, key, true);
  const auto response = bindingSuccessFor(request, key);
  ASSERT_TRUE(response);
  EXPECT_EQ(stunType(*response), kStunBindingSuccess);
  EXPECT_EQ(Bytes(response->begin() + 8, response->begin() + 20), Bytes(request.begin() + 8, request.begin() + 20));
  EXPECT_EQ(*response, encodeStun(kStunBindingSuccess, tx(), {}, key, true));
  EXPECT_TRUE(isAllocateOrBindingSuccess(*response));
  EXPECT_FALSE(bindingSuccessFor(encodeStun(kStunAllocateRequest, tx(), {}, key, false), key));
  EXPECT_FALSE(bindingSuccessFor(request, {}));
  EXPECT_FALSE(bindingSuccessFor(Bytes(request.begin(), request.begin() + 12), key));
}

TEST(VoipStun, ResponsesRecognised) {
  const Bytes success = encodeStun(kStunAllocateSuccess, tx(), {}, {}, false);
  EXPECT_TRUE(isAllocateOrBindingSuccess(success));
  EXPECT_FALSE(isAllocateError(success));
  const Bytes error =
      encodeStun(kStunAllocateError, tx(), stunAttribute(kStunAttrErrorCode, fromHex("00000401")), {}, false);
  EXPECT_TRUE(isAllocateError(error));
  EXPECT_EQ(stunErrorCode(error), 401);
  EXPECT_FALSE(stunErrorCode(success));
  const Bytes pong = encodeStun(kStunWhatsappPong, tx(), {}, {}, false);
  EXPECT_TRUE(isPong(pong, tx()));
  auto other = tx();
  other[0] ^= 1;
  EXPECT_FALSE(isPong(pong, other));
  EXPECT_FALSE(isPong(success, tx()));
  EXPECT_FALSE(isAllocateOrBindingSuccess(Bytes(success.begin(), success.begin() + 10)));
}

TEST(VoipStun, ClassifiesRelayPackets) {
  EXPECT_EQ(classify(fromHex("0101")), PacketKind::Stun);
  EXPECT_EQ(classify(fromHex("90780001")), PacketKind::Rtp);
  EXPECT_EQ(classify(fromHex("80c8")), PacketKind::Rtcp);
  EXPECT_EQ(classify(fromHex("91cf")), PacketKind::Rtcp);  // video RTCP with the profile bit
  EXPECT_EQ(classify(fromHex("4078")), PacketKind::Other);
  EXPECT_EQ(classify(fromHex("90")), PacketKind::Other);
}

TEST(VoipStun, AttributeWalkStopsAtTruncation) {
  Bytes packet = encodeStun(kStunAllocateSuccess, tx(), stunAttribute(0x4000, fromHex("010203")), {}, false);
  const auto attrs = stunAttributes(packet);
  ASSERT_EQ(attrs.size(), 1u);
  EXPECT_EQ(attrs[0].type, 0x4000);
  EXPECT_EQ(toHex(Bytes(attrs[0].value.begin(), attrs[0].value.end())), "010203");
  packet.resize(packet.size() - 2);
  EXPECT_TRUE(stunAttributes(packet).empty());
}
