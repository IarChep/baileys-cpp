#pragma once
// STUN as the WhatsApp relay speaks it over the call's DataChannel: the
// WASM-flavour Allocate (relay token, nine stream descriptors, XOR'd relay
// endpoint, MESSAGE-INTEGRITY under the relay key), the 0x0801 consent ping,
// binding-success answers to the relay's binding requests, response parsers,
// and the STUN / RTP / RTCP demultiplexer.
//
// Port of meowcaller stun/stun.go, relay/relay.go (ClassifyRelayPacket) and
// engine_group_relay.go (buildRelayBindingSuccess) @ c48c3e2 (Rajeh Taher,
// MIT), ports of whatsapp-rust wacore/src/voip/stun.rs and src/voip/transport.rs
// (João Lucas de Oliveira Lopes, MIT).
#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include "common.h"

namespace wa::voip {

inline constexpr uint16_t kStunBindingRequest = 0x0001, kStunAllocateRequest = 0x0003, kStunBindingSuccess = 0x0101,
                          kStunAllocateSuccess = 0x0103, kStunAllocateError = 0x0113, kStunWhatsappPing = 0x0801,
                          kStunWhatsappPong = 0x0802;
inline constexpr uint16_t kStunAttrMessageIntegrity = 0x0008, kStunAttrErrorCode = 0x0009,
                          kStunAttrWasmRelayEndpoint = 0x0016, kStunAttrFingerprint = 0x8028,
                          kStunAttrRelayToken = 0x4000, kStunAttrStreamDescriptors = 0x4024;

using StunTransactionId = std::array<uint8_t, 12>;

// One TLV, padded to 4 bytes.
[[nodiscard]] Bytes stunAttribute(uint16_t type, std::span<const uint8_t> value);
// Header + attrs, then MESSAGE-INTEGRITY (HMAC-SHA1 under integrityKey; empty
// key: none) and optionally FINGERPRINT.
[[nodiscard]] Bytes encodeStun(uint16_t type, const StunTransactionId& tx, std::span<const uint8_t> attrs,
                               std::span<const uint8_t> integrityKey, bool fingerprint);
// CRC-32 (IEEE, reflected) as used by FINGERPRINT before its XOR.
[[nodiscard]] uint32_t stunCrc32(std::span<const uint8_t> data) noexcept;

// IPv4 (host order, 157.240.226.133 = 0x9df0e285) and port XORed with the magic cookie.
[[nodiscard]] std::array<uint8_t, 6> xorRelayEndpoint(uint32_t ipv4, uint16_t port) noexcept;
// Attribute 0x4024: one protobuf descriptor per non-zero SSRC (deriveRelayStreamSsrcs order).
[[nodiscard]] Bytes wasmStreamDescriptors(const std::array<uint32_t, 9>& ssrcs);
[[nodiscard]] Bytes buildWasmAllocate(const StunTransactionId& tx, std::span<const uint8_t> relayToken,
                                      const std::array<uint8_t, 6>& xorEndpoint, const std::array<uint32_t, 9>& ssrcs,
                                      std::span<const uint8_t> integrityKey);
// WhatsApp's consent ping: type 0x0801, no attributes.
[[nodiscard]] std::array<uint8_t, 20> buildPing(const StunTransactionId& tx) noexcept;
// The answer to a relay binding request (same transaction, MI + FINGERPRINT);
// nullopt for anything else or without a key.
[[nodiscard]] std::optional<Bytes> bindingSuccessFor(std::span<const uint8_t> request,
                                                     std::span<const uint8_t> integrityKey);

[[nodiscard]] std::optional<uint16_t> stunType(std::span<const uint8_t> packet) noexcept;
[[nodiscard]] bool isAllocateOrBindingSuccess(std::span<const uint8_t> packet) noexcept;
[[nodiscard]] bool isAllocateError(std::span<const uint8_t> packet) noexcept;
[[nodiscard]] bool isPong(std::span<const uint8_t> packet, const StunTransactionId& tx) noexcept;
// class * 100 + number of an error response's ERROR-CODE.
[[nodiscard]] std::optional<uint16_t> stunErrorCode(std::span<const uint8_t> packet) noexcept;

struct StunAttribute {
  uint16_t type;
  std::span<const uint8_t> value;  // into the packet
};
// Attributes after the header; empty if the packet is not STUN or an attribute is truncated.
[[nodiscard]] std::vector<StunAttribute> stunAttributes(std::span<const uint8_t> packet);

enum class PacketKind : uint8_t { Stun, Rtp, Rtcp, Other };
// Demultiplexes relay traffic by its first two bytes.
[[nodiscard]] PacketKind classify(std::span<const uint8_t> packet) noexcept;

}  // namespace wa::voip
