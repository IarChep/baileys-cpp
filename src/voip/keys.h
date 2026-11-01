#pragma once
// WhatsApp VoIP key schedule: per-participant E2E SRTP keys derived from the
// call key, the RTP keystream, the WARP message-integrity tag and the
// participant/stream SSRCs.
//
// Port of meowcaller srtp/e2e.go, srtp/warp.go, rtp/ssrc.go, util/participant.go
// @ c48c3e2 (Rajeh Taher, MIT), themselves ports of whatsapp-rust
// wacore/src/voip/{e2e_srtp,warp,ssrc,mod}.rs (João Lucas de Oliveira Lopes, MIT).
#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace wa::voip {

// One participant's session keys (libsrtp AES_CM_128_HMAC_SHA1 layout).
struct SrtpKeys {
  std::array<uint8_t, 16> cipherKey{};
  std::array<uint8_t, 14> salt{};
  std::array<uint8_t, 20> authKey{};
};

// master = HKDF-SHA256(salt = 32 zero bytes, ikm = callKey[0:32], info =
// participantId, 46), then the libsrtp AES-CM PRF with labels 0/1/2 (RTP)
// or 3/4/5 (RTCP). Send keys come from our own participant id, receive keys
// from the peer's. Throws std::invalid_argument for a call key under 32 bytes.
[[nodiscard]] SrtpKeys deriveE2eSrtpKeys(std::span<const uint8_t> callKey, std::string_view participantId);
[[nodiscard]] SrtpKeys deriveE2eSrtcpKeys(std::span<const uint8_t> callKey, std::string_view participantId);

// RFC 3711 IV: salt, SSRC XORed at bytes 4-7, the 48-bit packet index
// (roc << 16 | seq) at bytes 8-13.
[[nodiscard]] std::array<uint8_t, 16> e2eRtpIv(const SrtpKeys& keys, uint32_t ssrc, uint32_t roc,
                                               uint16_t seq) noexcept;
// AES-128-CTR of an RTP payload in place (its own inverse).
void cryptPayload(const SrtpKeys& keys, uint32_t ssrc, uint16_t seq, uint32_t roc, std::span<uint8_t> inOut);

inline constexpr size_t kWarpTagLen = 4;
// First 4 bytes of HMAC-SHA1(authKey, packet || BE32(roc)), appended to every
// protected packet in place of the SRTP auth tag.
[[nodiscard]] std::array<uint8_t, kWarpTagLen> warpTag(std::span<const uint8_t> authKey,
                                                       std::span<const uint8_t> packet, uint32_t roc);

// Stream slots of a participant's SSRCs; the relay allocate advertises all
// nine in kRelayStreamSlots order.
inline constexpr uint32_t kSlotAudio = 0, kSlotVideo = 2, kSlotAppData = 6;
inline constexpr std::array<uint32_t, 9> kRelayStreamSlots{0, 1, 4, 2, 3, 5, 7, 8, 6};

// HKDF-SHA256(salt = LE32(slot), ikm = callId, info = participantId, 4) read
// as a little-endian u32.
[[nodiscard]] uint32_t deriveSsrc(std::string_view callId, std::string_view participantId, uint32_t slot);
[[nodiscard]] std::array<uint32_t, 9> deriveRelayStreamSsrcs(std::string_view callId, std::string_view participantId);

// Device-qualified participant id used as HKDF info: resource stripped, a
// bare "<user>@lid" gets the implicit ":0" device, everything else unchanged.
[[nodiscard]] std::string participantId(std::string_view jid);

}  // namespace wa::voip
