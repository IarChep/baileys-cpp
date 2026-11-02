#include "voip/stanza.h"

#include <stdexcept>

#include "binary/node_utils.h"
#include "json.h"

namespace wa::voip {
namespace {

using binary::node;
using Kids = std::vector<BinaryNode>;
using Attrs = std::map<std::string, std::string>;

Bytes bytes(std::span<const uint8_t> b) { return Bytes(b.begin(), b.end()); }

BinaryNode callWrap(std::string_view to, std::optional<std::string_view> id, BinaryNode action) {
  Attrs attrs{{"to", std::string(to)}};
  if (id) attrs["id"] = std::string(*id);
  return node("call", std::move(attrs), Kids{std::move(action)});
}

BinaryNode action(std::string tag, std::string_view callId, std::string_view creator, Kids kids) {
  return node(std::move(tag), {{"call-id", std::string(callId)}, {"call-creator", std::string(creator)}},
              std::move(kids));
}

BinaryNode audio(const std::string& rate) { return node("audio", {{"enc", "opus"}, {"rate", rate}}); }
BinaryNode encopt() { return node("encopt", {{"keygen", "2"}}); }
BinaryNode capabilityNode(std::span<const uint8_t> blob) { return node("capability", {{"ver", "1"}}, bytes(blob)); }

BinaryNode destination(const std::vector<std::string>& devices) {
  Kids tos;
  for (const auto& d : devices) tos.push_back(node("to", {{"jid", d}}));
  return node("destination", {}, std::move(tos));
}

BinaryNode encNode(const OfferDeviceKey& k) {
  return node("enc", {{"v", "2"}, {"type", k.encType}, {"count", "0"}}, k.ciphertext);
}

const Bytes* contentBytes(const BinaryNode& n) { return std::get_if<Bytes>(&n.content); }

Bytes contentOf(const BinaryNode& n) {
  if (const auto* b = contentBytes(n)) return *b;
  if (const auto* s = std::get_if<std::string>(&n.content)) return Bytes(s->begin(), s->end());
  return {};
}

uint32_t attrU32(const BinaryNode& n, const std::string& key) {
  return static_cast<uint32_t>(parseUint(binary::attrOr(n, key)).value_or(0) & 0xffffffffu);
}

constexpr size_t kMaxRelayTokens = 64;

RelayData parseRelay(const BinaryNode& relay) {
  RelayData rd;
  if (const BinaryNode* key = binary::getChild(relay, "key")) rd.key = contentOf(*key);
  const std::string peerPid = binary::attrOr(relay, "peer_pid");
  for (const auto& c : binary::getAllChildren(relay)) {
    if (c.tag == "token") {
      const auto id = parseUint(binary::attrOr(c, "id"));
      const size_t index = id ? static_cast<size_t>(*id) : rd.tokens.size();
      if (index >= kMaxRelayTokens) continue;
      if (rd.tokens.size() <= index) rd.tokens.resize(index + 1);
      rd.tokens[index] = contentOf(c);
    } else if (c.tag == "participant") {
      if (!peerPid.empty() && binary::attrOr(c, "pid") == peerPid) rd.peerJid = binary::attrOr(c, "jid");
    } else if (c.tag == "te2") {
      const Bytes addr = contentOf(c);
      if (addr.size() != 6) continue;  // IPv4:port only
      RelayEndpoint ep;
      ep.relayId = attrU32(c, "relay_id");
      ep.relayName = binary::attrOr(c, "relay_name");
      ep.tokenId = attrU32(c, "token_id");
      ep.authTokenId = attrU32(c, "auth_token_id");
      ep.fna = binary::attrOr(c, "is_fna") == "1";
      ep.ipv4 = uint32_t{addr[0]} << 24 | uint32_t{addr[1]} << 16 | uint32_t{addr[2]} << 8 | addr[3];
      ep.port = static_cast<uint16_t>(static_cast<unsigned>(addr[4]) << 8 | addr[5]);
      rd.endpoints.push_back(std::move(ep));
    }
  }
  return rd;
}

const BinaryNode* findTag(const BinaryNode& n, std::string_view tag) {
  if (n.tag == tag) return &n;
  for (const auto& c : binary::getAllChildren(n))
    if (const BinaryNode* r = findTag(c, tag)) return r;
  return nullptr;
}

}  // namespace

BinaryNode buildOffer(const OfferParams& p) {
  Kids kids;
  if (p.privacyToken) kids.push_back(node("privacy", {}, *p.privacyToken));
  kids.push_back(audio("8000"));
  kids.push_back(audio("16000"));
  if (p.video)
    kids.push_back(node("video", {{"enc", "h.264"},
                                  {"dec", "H264"},
                                  {"screen_width", "1920"},
                                  {"screen_height", "1080"},
                                  {"device_orientation", "0"}}));
  kids.push_back(node("net", {{"medium", "3"}}));
  if (p.capability) kids.push_back(capabilityNode(*p.capability));
  if (p.deviceKeys.size() > 1) {
    Kids tos;
    for (const auto& k : p.deviceKeys) tos.push_back(node("to", {{"jid", k.deviceJid}}, Kids{encNode(k)}));
    kids.push_back(node("destination", {}, std::move(tos)));
  } else if (p.deviceKeys.size() == 1) {
    kids.push_back(encNode(p.deviceKeys[0]));
  }
  kids.push_back(encopt());
  if (p.deviceIdentity) kids.push_back(node("device-identity", {}, *p.deviceIdentity));
  return callWrap(p.to, std::nullopt, action("offer", p.callId, p.callCreator, std::move(kids)));
}

BinaryNode buildAccept(const AcceptParams& p) {
  Kids kids;
  for (const auto& rate : p.audioRates) kids.push_back(audio(rate));
  if (p.video) kids.push_back(node("video", {{"dec", "H264"}, {"device_orientation", "0"}}));
  if (p.relayTe) kids.push_back(node("te", {{"priority", "2"}}, *p.relayTe));
  kids.push_back(node("net", {{"medium", "2"}}));
  kids.push_back(encopt());
  if (!p.metadata.empty()) kids.push_back(node("metadata", p.metadata));
  if (p.capability) kids.push_back(capabilityNode(*p.capability));
  if (p.rte) kids.push_back(node("rte", {}, *p.rte));
  if (p.voipSettings) kids.push_back(node("voip_settings", {{"uncompressed", "1"}}, *p.voipSettings));
  return callWrap(p.to, p.id, action("accept", p.callId, p.callCreator, std::move(kids)));
}

BinaryNode buildPreaccept(std::string_view callId, std::string_view to, std::string_view callCreator,
                          std::string_view id, const std::vector<std::string>& audioRates, bool video,
                          std::span<const uint8_t> capability) {
  Kids kids;
  for (const auto& rate : audioRates) kids.push_back(audio(rate));
  if (video)
    kids.push_back(
        node("video", {{"dec", "H264"}, {"device_orientation", "0"}, {"screen_width", "0"}, {"screen_height", "0"}}));
  kids.push_back(encopt());
  kids.push_back(capabilityNode(capability));
  return callWrap(to, id, action("preaccept", callId, callCreator, std::move(kids)));
}

BinaryNode buildTransport(const TransportParams& p) {
  Attrs attrs{{"call-id", p.callId}, {"call-creator", p.callCreator}};
  if (p.p2pCandRound) attrs["p2p-cand-round"] = *p.p2pCandRound;
  if (p.transportMessageType) attrs["transport-message-type"] = *p.transportMessageType;
  Kids kids;
  if (p.relayTe) kids.push_back(node("te", {{"priority", "1"}}, *p.relayTe));
  Attrs net{{"medium", "2"}};
  if (p.transportMessageType != "9") net["protocol"] = "0";
  kids.push_back(node("net", std::move(net)));
  return callWrap(p.to, std::nullopt, node("transport", std::move(attrs), std::move(kids)));
}

std::string encodeLatency(uint32_t rttMs) { return std::to_string(uint64_t{0x02000000} + rttMs); }

uint32_t decodeLatency(std::string_view encoded) noexcept {
  const auto v = parseUint(encoded);
  if (!v || *v < 0x02000000 || *v > 0x02000000 + uint64_t{UINT32_MAX}) return 0;
  return static_cast<uint32_t>(*v - 0x02000000);
}

BinaryNode buildRelayLatency(const RelayLatencyParams& p) {
  Kids kids{node("te", {{"latency", encodeLatency(p.latencyMs)}, {"relay_name", p.relayName}}, p.address)};
  if (!p.devices.empty()) kids.push_back(destination(p.devices));
  return callWrap(p.to, std::nullopt, action("relaylatency", p.callId, p.callCreator, std::move(kids)));
}

BinaryNode buildHeartbeat(std::string_view callId, std::string_view callCreator, std::string_view id) {
  return callWrap(std::string(callId) + "@call", id, action("heartbeat", callId, callCreator, {}));
}

BinaryNode buildTerminate(const TerminateParams& p) {
  Attrs attrs{{"call-id", p.callId}, {"call-creator", p.callCreator}};
  if (p.reason) attrs["reason"] = *p.reason;
  BinaryNode term = node("terminate", std::move(attrs));
  if (!p.targetDevices.empty()) term.content = Kids{destination(p.targetDevices)};
  return callWrap(p.to, std::nullopt, std::move(term));
}

BinaryNode buildReject(std::string_view callId, std::string_view to, std::string_view callCreator) {
  return callWrap(to, std::nullopt,
                  node("reject", {{"call-id", std::string(callId)}, {"call-creator", std::string(callCreator)}}));
}

BinaryNode buildMuteV2(std::string_view callId, std::string_view to, std::string_view callCreator, bool muted) {
  return callWrap(to, std::nullopt,
                  node("mute_v2", {{"call-id", std::string(callId)},
                                   {"call-creator", std::string(callCreator)},
                                   {"mute-state", muted ? "1" : "0"}}));
}

BinaryNode buildVideoState(const VideoStateParams& p) {
  Attrs attrs{{"call-id", p.callId}, {"call-creator", p.callCreator}, {"state", std::to_string(p.state)}};
  if (!p.dec.empty()) attrs["dec"] = p.dec;
  if (p.state == kVideoUpgradeRequestV2) attrs["voip_settings"] = "video";
  if (p.deviceOrientation) attrs["device_orientation"] = std::to_string(*p.deviceOrientation);
  return callWrap(p.to, p.wrapperId, node("video", std::move(attrs)));
}

bool offerHasVideo(const BinaryNode& offer) { return binary::getChild(offer, "video") != nullptr; }

std::optional<BinaryNode> buildTypedCallAck(const BinaryNode& call, std::string_view type) {
  const std::string id = binary::attrOr(call, "id"), from = binary::attrOr(call, "from");
  if (id.empty() || from.empty()) return std::nullopt;
  Attrs attrs{{"class", "call"}, {"id", id}, {"to", from}, {"type", std::string(type)}};
  if (const std::string participant = binary::attrOr(call, "participant"); !participant.empty() && participant != from)
    attrs["participant"] = participant;
  if (const std::string recipient = binary::attrOr(call, "recipient"); !recipient.empty())
    attrs["recipient"] = recipient;
  return node("ack", std::move(attrs));
}

bool isEndedOffer(const BinaryNode& offer) {
  return binary::attrOr(offer, "is_call_ended") == "1" || !binary::attrOr(offer, "terminate_reason").empty();
}

std::optional<RelayData> findRelay(const BinaryNode& n) {
  const BinaryNode* relay = findTag(n, "relay");
  if (!relay) return std::nullopt;
  return parseRelay(*relay);
}

const RelayEndpoint* chooseEndpoint(const RelayData& relay, bool inbound) noexcept {
  if (inbound)
    for (const auto& e : relay.endpoints)
      if (e.fna) return &e;
  for (const auto& e : relay.endpoints)
    if (!e.fna && e.authTokenId != 0) return &e;
  for (const auto& e : relay.endpoints)
    if (!e.fna) return &e;
  return relay.endpoints.empty() ? nullptr : &relay.endpoints.front();
}

std::optional<VoipSettings> parseVoipSettings(std::string_view text) {
  if (text.find_first_not_of(" \t\r\n") == std::string_view::npos) return VoipSettings{};
  try {
    const json::Doc doc = orThrow(json::Doc::parse(text));
    auto str = [&](const char* section, const char* key) {
      yyjson_val* v = json::get(json::get(doc.root(), section), key);
      return yyjson_is_str(v) ? std::string(yyjson_get_str(v)) : std::string();
    };
    VoipSettings vs;
    vs.present = true;
    vs.useMlow = str("encode", "use_mlow_codec_v1") != "false";
    vs.frameMs = static_cast<int>(parseInt(str("encode", "frame_ms")).value_or(0));
    vs.targetBitrate = static_cast<int>(parseInt(str("rc", "target_bitrate")).value_or(0));
    return vs;
  } catch (const std::exception&) {
    return std::nullopt;
  }
}

CapabilityBit capabilityBit(std::optional<uint32_t> version, std::span<const uint8_t> blob, uint32_t index) noexcept {
  if (!version || *version < 1 || blob.size() < 2 || blob[0] != 1) return CapabilityBit::Clear;
  const size_t declared = blob[1];
  const auto mask = blob.subspan(2);
  if (declared > mask.size()) return CapabilityBit::Clear;  // truncated: the peer's parser rejects it whole
  const size_t byte = (index / 8) & 31;                     // the client masks the byte index the same way
  if (byte >= declared) return CapabilityBit::Clear;
  return (mask[byte] >> (index % 8) & 1) != 0 ? CapabilityBit::Set : CapabilityBit::Clear;
}

CapabilityBit peerCapabilityBit(const BinaryNode& action, uint32_t index) {
  const BinaryNode* cap = binary::getChild(action, "capability");
  if (!cap) return CapabilityBit::Unknown;
  const auto ver = parseUint(binary::attrOr(*cap, "ver"));
  const Bytes blob = contentOf(*cap);
  return capabilityBit(ver && *ver <= UINT32_MAX ? std::optional<uint32_t>(static_cast<uint32_t>(*ver)) : std::nullopt,
                       blob, index);
}

}  // namespace wa::voip
