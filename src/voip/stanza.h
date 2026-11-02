#pragma once
// Call signaling stanzas: builders for everything a 1:1 call sends
// (<offer>, <preaccept>, <accept>, <transport>, <relaylatency>, <heartbeat>,
// <terminate>, <reject>, <mute_v2>, <video>, typed call acks) and parsers for
// what it receives (relay allocation, voip_settings, capability bits).
// Child order inside <offer> is load-bearing (the server answers 439 otherwise).
//
// Port of meowcaller signaling/{stanza,video,voipsettings,participant_state}.go
// and engine.go (relay parsing) @ c48c3e2 (Rajeh Taher, MIT); accept child
// order, capability bits and the Opus settings follow whatsapp-rust
// wacore/src/stanza/call.rs @ 0d1373a8 (João Lucas de Oliveira Lopes, MIT).
#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "binary/node.h"
#include "common.h"

namespace wa::voip {

using binary::BinaryNode;

// <capability ver="1"> blobs: [version][mask length][mask...]. Index 31 is
// use_mlow_codec_v1 (capability[5] & 0x80); the Opus variants clear it.
inline constexpr std::array<uint8_t, 7> kCapabilityOffer{0x01, 0x05, 0xf7, 0x09, 0xe0, 0xbb, 0x13};
inline constexpr std::array<uint8_t, 7> kCapabilityPreaccept{0x01, 0x05, 0xf7, 0x09, 0xe0, 0xbb, 0x07};
inline constexpr std::array<uint8_t, 7> kCapabilityOpusOffer{0x01, 0x05, 0xf7, 0x09, 0xe0, 0x3b, 0x13};
inline constexpr std::array<uint8_t, 7> kCapabilityOpusPreaccept{0x01, 0x05, 0xf7, 0x09, 0xe0, 0x3b, 0x07};
// A video <offer>'s (whatsapp-rust CAPABILITY_VIDEO_OFFER: meowcaller's 0xfa variant left
// Android callees with video that never rendered).
inline constexpr std::array<uint8_t, 7> kCapabilityVideoOffer{0x01, 0x05, 0xf7, 0x09, 0xe0, 0xbb, 0x53};
inline constexpr std::array<uint8_t, 7> kCapabilityOpusVideoOffer{0x01, 0x05, 0xf7, 0x09, 0xe0, 0x3b, 0x53};
inline constexpr uint32_t kCapabilityIndexMlow = 31;
// An Opus <accept> also tells the peer's decoder (Android keeps MLow otherwise).
inline constexpr std::string_view kOpusAcceptVoipSettings =
    R"({"encode":{"use_mlow_codec_v1":"false"},"options":{"enable_48khz_rtp_clock":"false"}})";

struct OfferDeviceKey {
  std::string deviceJid;
  Bytes ciphertext;
  std::string encType;  // "pkmsg" | "msg"
};

struct OfferParams {
  std::string callId, to, callCreator;
  std::vector<OfferDeviceKey> deviceKeys;  // one: inline <enc>; several: <destination>
  std::optional<Bytes> privacyToken;
  std::optional<Bytes> capability;
  std::optional<Bytes> deviceIdentity;  // required when any key is a pkmsg
  bool video = false;
};
// privacy -> audio 8k -> audio 16k -> [video] -> net -> capability -> enc|destination -> encopt -> device-identity.
// The <call> id is the caller's to add.
[[nodiscard]] BinaryNode buildOffer(const OfferParams& p);

struct AcceptParams {
  std::string callId, to, callCreator, id;
  std::vector<std::string> audioRates;
  std::optional<Bytes> relayTe;
  std::optional<Bytes> capability;
  std::map<std::string, std::string> metadata;  // empty: no <metadata>
  std::optional<Bytes> rte;
  std::optional<Bytes> voipSettings;
  bool video = false;
};
// audio -> [video] -> [te priority=2] -> net medium=2 -> encopt -> [metadata] -> [capability] -> [rte] ->
// [voip_settings].
[[nodiscard]] BinaryNode buildAccept(const AcceptParams& p);
// audio -> [video] -> encopt -> capability, wrapped with id.
[[nodiscard]] BinaryNode buildPreaccept(std::string_view callId, std::string_view to, std::string_view callCreator,
                                        std::string_view id, const std::vector<std::string>& audioRates, bool video,
                                        std::span<const uint8_t> capability);

struct TransportParams {
  std::string callId, to, callCreator;
  std::optional<std::string> p2pCandRound, transportMessageType;
  std::optional<Bytes> relayTe;
};
[[nodiscard]] BinaryNode buildTransport(const TransportParams& p);

// Relay latency on the wire: 0x2000000 + rtt in ms.
[[nodiscard]] std::string encodeLatency(uint32_t rttMs);
[[nodiscard]] uint32_t decodeLatency(std::string_view encoded) noexcept;  // 0 when not a latency

struct RelayLatencyParams {
  std::string callId, to, callCreator;
  uint32_t latencyMs = 0;
  std::string relayName;
  Bytes address;
  std::vector<std::string> devices;  // empty for the callee's answers
};
[[nodiscard]] BinaryNode buildRelayLatency(const RelayLatencyParams& p);
[[nodiscard]] BinaryNode buildHeartbeat(std::string_view callId, std::string_view callCreator, std::string_view id);

struct TerminateParams {
  std::string callId, to, callCreator;
  std::optional<std::string> reason;
  std::vector<std::string> targetDevices;
};
[[nodiscard]] BinaryNode buildTerminate(const TerminateParams& p);
[[nodiscard]] BinaryNode buildReject(std::string_view callId, std::string_view to, std::string_view callCreator);
[[nodiscard]] BinaryNode buildMuteV2(std::string_view callId, std::string_view to, std::string_view callCreator,
                                     bool muted);

// In-call video states.
inline constexpr int kVideoDisabled = 0, kVideoEnabled = 1, kVideoUpgradeRequest = 3, kVideoUpgradeAccept = 4,
                     kVideoUpgradeReject = 5, kVideoStopped = 6, kVideoUpgradeCancel = 8, kVideoUpgradeRequestV2 = 11;
struct VideoStateParams {
  std::string callId, to, callCreator, wrapperId;
  int state = kVideoDisabled;
  std::string dec;                       // empty: absent
  std::optional<int> deviceOrientation;  // 0..3
};
[[nodiscard]] BinaryNode buildVideoState(const VideoStateParams& p);
[[nodiscard]] bool offerHasVideo(const BinaryNode& offer);

// <ack class="call" type=...> for a received <call>, keeping its routing
// (participant, recipient); nullopt without id/from. A <video> stanza needs
// type="video": a generic ack makes the peer cancel the upgrade.
[[nodiscard]] std::optional<BinaryNode> buildTypedCallAck(const BinaryNode& call, std::string_view type);
// An offer-shaped "call ended" notification (is_call_ended / terminate_reason), not a live call.
[[nodiscard]] bool isEndedOffer(const BinaryNode& offer);

struct RelayEndpoint {
  uint32_t relayId = 0, tokenId = 0, authTokenId = 0;
  std::string relayName;
  bool fna = false;
  uint32_t ipv4 = 0;  // host order
  uint16_t port = 0;
};
struct RelayData {
  Bytes key;                             // <key>: the STUN MESSAGE-INTEGRITY key
  std::vector<Bytes> tokens;             // indexed by <token id>
  std::vector<RelayEndpoint> endpoints;  // IPv4 <te2> only
  std::string peerJid;                   // the relay's elected peer device (peer_pid), "" if none
};
// The first <relay> anywhere under `n`, parsed.
[[nodiscard]] std::optional<RelayData> findRelay(const BinaryNode& n);
// Inbound calls must allocate on the caller's FNA relay; outbound ones prefer
// a non-FNA endpoint with an auth token. nullptr when there is none.
[[nodiscard]] const RelayEndpoint* chooseEndpoint(const RelayData& relay, bool inbound) noexcept;

// The codec-relevant part of <voip_settings> JSON (values are strings on the wire).
struct VoipSettings {
  bool useMlow = true;
  int frameMs = 0, targetBitrate = 0;
  bool present = false;
};
// nullopt for malformed JSON; empty text is the MLow default.
[[nodiscard]] std::optional<VoipSettings> parseVoipSettings(std::string_view json);

// One capability index: a missing node is Unknown (the peer said nothing),
// an empty, truncated, unreadable or other-version blob is Clear.
enum class CapabilityBit : uint8_t { Set, Clear, Unknown };
[[nodiscard]] CapabilityBit capabilityBit(std::optional<uint32_t> version, std::span<const uint8_t> blob,
                                          uint32_t index) noexcept;
// capabilityBit() of the <capability> child of an offer/preaccept/accept.
[[nodiscard]] CapabilityBit peerCapabilityBit(const BinaryNode& action, uint32_t index);

}  // namespace wa::voip
