#include "voip/keys.h"

#include <algorithm>
#include <stdexcept>

#include "common.h"
#include "crypto/cipher.h"

namespace wa::voip {
namespace {

Bytes toBytes(std::string_view s) { return Bytes(s.begin(), s.end()); }

// libsrtp's AES-CM PRF: AES-128-CTR over zeros, IV = master salt padded to 16
// bytes with the label XORed into byte 7.
template <size_t N>
std::array<uint8_t, N> aesCmPrf(const Bytes& masterKey, const Bytes& masterSalt, uint8_t label) {
  Bytes iv(16, 0);
  std::copy(masterSalt.begin(), masterSalt.end(), iv.begin());
  iv[7] ^= label;
  const Bytes stream = crypto::aesCtr(Bytes(N, 0), masterKey, iv);
  std::array<uint8_t, N> out{};
  std::copy(stream.begin(), stream.end(), out.begin());
  return out;
}

SrtpKeys deriveKeys(std::span<const uint8_t> callKey, std::string_view participantId, uint8_t firstLabel) {
  if (callKey.size() < 32) throw std::invalid_argument("voip: call key shorter than 32 bytes");
  const Bytes master =
      crypto::hkdf(Bytes(callKey.begin(), callKey.begin() + 32), 46, Bytes(32, 0), toBytes(participantId));
  const Bytes masterKey(master.begin(), master.begin() + 16), masterSalt(master.begin() + 16, master.begin() + 30);
  SrtpKeys keys;
  keys.cipherKey = aesCmPrf<16>(masterKey, masterSalt, firstLabel);
  keys.authKey = aesCmPrf<20>(masterKey, masterSalt, static_cast<uint8_t>(firstLabel + 1));
  keys.salt = aesCmPrf<14>(masterKey, masterSalt, static_cast<uint8_t>(firstLabel + 2));
  return keys;
}

}  // namespace

SrtpKeys deriveE2eSrtpKeys(std::span<const uint8_t> callKey, std::string_view participantId) {
  return deriveKeys(callKey, participantId, 0x00);
}

SrtpKeys deriveE2eSrtcpKeys(std::span<const uint8_t> callKey, std::string_view participantId) {
  return deriveKeys(callKey, participantId, 0x03);
}

std::array<uint8_t, 16> e2eRtpIv(const SrtpKeys& keys, uint32_t ssrc, uint32_t roc, uint16_t seq) noexcept {
  std::array<uint8_t, 16> iv{};
  std::copy(keys.salt.begin(), keys.salt.end(), iv.begin());
  for (int i = 0; i < 4; ++i) iv[static_cast<size_t>(4 + i)] ^= static_cast<uint8_t>(ssrc >> (24 - 8 * i));
  const uint64_t index = (uint64_t{roc} << 16) | seq;  // 48 bits: roc < 2^32
  for (int i = 0; i < 6; ++i) iv[static_cast<size_t>(8 + i)] ^= static_cast<uint8_t>(index >> (40 - 8 * i));
  return iv;
}

void cryptPayload(const SrtpKeys& keys, uint32_t ssrc, uint16_t seq, uint32_t roc, std::span<uint8_t> inOut) {
  if (inOut.empty()) return;
  const auto iv = e2eRtpIv(keys, ssrc, roc, seq);
  const Bytes out = crypto::aesCtr(Bytes(inOut.begin(), inOut.end()),
                                   Bytes(keys.cipherKey.begin(), keys.cipherKey.end()), Bytes(iv.begin(), iv.end()));
  std::copy(out.begin(), out.end(), inOut.begin());
}

std::array<uint8_t, kWarpTagLen> warpTag(std::span<const uint8_t> authKey, std::span<const uint8_t> packet,
                                         uint32_t roc) {
  const std::array<uint8_t, 4> rocBe{static_cast<uint8_t>(roc >> 24), static_cast<uint8_t>(roc >> 16),
                                     static_cast<uint8_t>(roc >> 8), static_cast<uint8_t>(roc)};
  const Bytes mac = crypto::hmacSha1(authKey, {packet, rocBe});
  std::array<uint8_t, kWarpTagLen> tag{};
  std::copy_n(mac.begin(), kWarpTagLen, tag.begin());
  return tag;
}

uint32_t deriveSsrc(std::string_view callId, std::string_view participantId, uint32_t slot) {
  const Bytes salt{static_cast<uint8_t>(slot), static_cast<uint8_t>(slot >> 8), static_cast<uint8_t>(slot >> 16),
                   static_cast<uint8_t>(slot >> 24)};
  const Bytes okm = crypto::hkdf(toBytes(callId), 4, salt, toBytes(participantId));
  return uint32_t{okm[0]} | uint32_t{okm[1]} << 8 | uint32_t{okm[2]} << 16 | uint32_t{okm[3]} << 24;
}

std::array<uint32_t, 9> deriveRelayStreamSsrcs(std::string_view callId, std::string_view participantId) {
  std::array<uint32_t, 9> out{};
  for (size_t i = 0; i < kRelayStreamSlots.size(); ++i)
    out[i] = deriveSsrc(callId, participantId, kRelayStreamSlots[i]);
  return out;
}

std::string participantId(std::string_view jid) {
  std::string_view bare = jid.substr(0, jid.find('/'));
  while (!bare.empty() && (bare.front() == ' ' || bare.front() == '\t')) bare.remove_prefix(1);
  while (!bare.empty() && (bare.back() == ' ' || bare.back() == '\t')) bare.remove_suffix(1);
  // the last '@' (libstdc++'s rfind counts down past 0, which the integer sanitizer flags)
  size_t at = std::string_view::npos;
  for (size_t i = bare.size(); i > 0; --i)
    if (bare[i - 1] == '@') {
      at = i - 1;
      break;
    }
  if (at == std::string_view::npos || at == 0) return std::string(bare);
  const std::string_view user = bare.substr(0, at), domain = bare.substr(at + 1);
  if (domain == "lid" && user.find(':') == std::string_view::npos) return std::string(user) + ":0@lid";
  return std::string(bare);
}

}  // namespace wa::voip
