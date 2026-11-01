// Call stanza builders and parsers. The expected shapes are meowcaller's
// signaling tests (signaling/stanza_test.go, video_test.go,
// voipsettings_test.go @ c48c3e2) and whatsapp-rust's stanza/call.rs.
#include <gtest/gtest.h>

#include <string>
#include <vector>

#include "binary/node_utils.h"
#include "common.h"
#include "voip/stanza.h"

using namespace wa;
using namespace wa::voip;
using binary::BinaryNode;

namespace {

const std::string kPeer = "214482127208608@lid";
const std::string kCreator = "243426515787784:19@lid";

const BinaryNode& action(const BinaryNode& call) {
  EXPECT_EQ(call.tag, "call");
  return binary::getAllChildren(call).at(0);
}

std::vector<std::string> childTags(const BinaryNode& call) {
  std::vector<std::string> tags;
  for (const auto& c : binary::getAllChildren(action(call))) tags.push_back(c.tag);
  return tags;
}

Bytes content(const BinaryNode& n) {
  const auto* b = std::get_if<Bytes>(&n.content);
  return b ? *b : Bytes{};
}

std::string at(const BinaryNode& n, const std::string& key) { return binary::attrOr(n, key, "<absent>"); }

using Tags = std::vector<std::string>;

}  // namespace

TEST(VoipStanza, OfferChildOrderIsLoadBearing) {
  const BinaryNode call = buildOffer({.callId = "CID",
                                      .to = kPeer,
                                      .callCreator = kCreator,
                                      .deviceKeys = {{.deviceJid = kPeer, .ciphertext = {1, 2, 3}, .encType = "pkmsg"}},
                                      .privacyToken = Bytes{0xaa, 0xbb},
                                      .capability = Bytes(kCapabilityOffer.begin(), kCapabilityOffer.end()),
                                      .deviceIdentity = Bytes{0xcc}});
  EXPECT_EQ(childTags(call),
            (Tags{"privacy", "audio", "audio", "net", "capability", "enc", "encopt", "device-identity"}));
  EXPECT_EQ(at(call, "to"), kPeer);
  const BinaryNode& offer = action(call);
  EXPECT_EQ(offer.tag, "offer");
  EXPECT_EQ(at(offer, "call-id"), "CID");
  EXPECT_EQ(at(offer, "call-creator"), kCreator);
  const auto& kids = binary::getAllChildren(offer);
  EXPECT_EQ(content(kids[0]), (Bytes{0xaa, 0xbb}));
  EXPECT_EQ(at(kids[1], "enc"), "opus");
  EXPECT_EQ(at(kids[1], "rate"), "8000");
  EXPECT_EQ(at(kids[2], "rate"), "16000");
  EXPECT_EQ(at(kids[3], "medium"), "3");
  EXPECT_EQ(at(kids[4], "ver"), "1");
  EXPECT_EQ(toHex(content(kids[4])), "0105f709e0bb13");
  EXPECT_EQ(at(kids[5], "v"), "2");
  EXPECT_EQ(at(kids[5], "type"), "pkmsg");
  EXPECT_EQ(at(kids[5], "count"), "0");
  EXPECT_EQ(content(kids[5]), (Bytes{1, 2, 3}));
  EXPECT_EQ(at(kids[6], "keygen"), "2");
  EXPECT_EQ(content(kids[7]), Bytes{0xcc});
}

TEST(VoipStanza, OfferMultiDeviceUsesDestination) {
  const BinaryNode call = buildOffer({.callId = "CID",
                                      .to = kPeer,
                                      .callCreator = kCreator,
                                      .deviceKeys = {{.deviceJid = kPeer, .ciphertext = {1}, .encType = "pkmsg"},
                                                     {.deviceJid = kCreator, .ciphertext = {2}, .encType = "msg"}}});
  EXPECT_EQ(childTags(call), (Tags{"audio", "audio", "net", "destination", "encopt"}));
  const BinaryNode* dest = binary::getChild(action(call), "destination");
  ASSERT_TRUE(dest);
  const auto& tos = binary::getAllChildren(*dest);
  ASSERT_EQ(tos.size(), 2u);
  EXPECT_EQ(at(tos[1], "jid"), kCreator);
  const BinaryNode* enc = binary::getChild(tos[1], "enc");
  ASSERT_TRUE(enc);
  EXPECT_EQ(at(*enc, "type"), "msg");
  EXPECT_EQ(content(*enc), Bytes{2});
}

TEST(VoipStanza, OfferAdvertisesVideoAfterAudio) {
  const BinaryNode call = buildOffer({.callId = "CID", .to = kPeer, .callCreator = kCreator, .video = true});
  EXPECT_EQ(childTags(call), (Tags{"audio", "audio", "video", "net", "encopt"}));
  const BinaryNode* v = binary::getChild(action(call), "video");
  EXPECT_EQ(at(*v, "enc"), "h.264");
  EXPECT_EQ(at(*v, "dec"), "H264");
  EXPECT_EQ(at(*v, "screen_width"), "1920");
  EXPECT_EQ(at(*v, "screen_height"), "1080");
  EXPECT_EQ(at(*v, "device_orientation"), "0");
  EXPECT_TRUE(offerHasVideo(action(call)));
  EXPECT_FALSE(offerHasVideo(action(buildOffer({.callId = "CID", .to = kPeer, .callCreator = kCreator}))));
}

TEST(VoipStanza, AcceptShapeFollowsWhatsappRust) {
  const BinaryNode call =
      buildAccept({.callId = "CID",
                   .to = kPeer,
                   .callCreator = kCreator,
                   .id = "ACC1",
                   .audioRates = {"16000"},
                   .relayTe = Bytes(6, 0),
                   .capability = Bytes(kCapabilityOpusOffer.begin(), kCapabilityOpusOffer.end()),
                   .metadata = {{"peer_abtest_bucket_id_list", "125208,94276"}},
                   .voipSettings = Bytes(kOpusAcceptVoipSettings.begin(), kOpusAcceptVoipSettings.end())});
  EXPECT_EQ(childTags(call), (Tags{"audio", "te", "net", "encopt", "metadata", "capability", "voip_settings"}));
  EXPECT_EQ(at(call, "id"), "ACC1");
  const BinaryNode& a = action(call);
  EXPECT_EQ(at(*binary::getChild(a, "te"), "priority"), "2");
  EXPECT_EQ(at(*binary::getChild(a, "net"), "medium"), "2");
  EXPECT_EQ(at(*binary::getChild(a, "metadata"), "peer_abtest_bucket_id_list"), "125208,94276");
  EXPECT_EQ(toHex(content(*binary::getChild(a, "capability"))), "0105f709e03b13");
  const BinaryNode* vs = binary::getChild(a, "voip_settings");
  EXPECT_EQ(at(*vs, "uncompressed"), "1");
  const Bytes json = content(*vs);
  EXPECT_EQ(std::string(json.begin(), json.end()),
            R"({"encode":{"use_mlow_codec_v1":"false"},"options":{"enable_48khz_rtp_clock":"false"}})");
  EXPECT_EQ(
      childTags(buildAccept(
          {.callId = "CID", .to = kPeer, .callCreator = kCreator, .id = "A", .audioRates = {"16000"}, .video = true})),
      (Tags{"audio", "video", "net", "encopt"}));
}

TEST(VoipStanza, PreacceptShape) {
  const Bytes cap(kCapabilityPreaccept.begin(), kCapabilityPreaccept.end());
  const BinaryNode pre = buildPreaccept("CID", kPeer, kCreator, "abcd1234", {"8000", "16000"}, false, cap);
  EXPECT_EQ(childTags(pre), (Tags{"audio", "audio", "encopt", "capability"}));
  EXPECT_EQ(at(pre, "id"), "abcd1234");
  EXPECT_EQ(toHex(content(*binary::getChild(action(pre), "capability"))), "0105f709e0bb07");
  const BinaryNode video = buildPreaccept("CID", kPeer, kCreator, "x", {"16000"}, true, cap);
  EXPECT_EQ(childTags(video), (Tags{"audio", "video", "encopt", "capability"}));
  const BinaryNode* v = binary::getChild(action(video), "video");
  EXPECT_EQ(at(*v, "dec"), "H264");
  EXPECT_EQ(at(*v, "screen_width"), "0");
}

TEST(VoipStanza, TransportNetProtocolRule) {
  const BinaryNode t1 = buildTransport({.callId = "CID",
                                        .to = kPeer,
                                        .callCreator = kCreator,
                                        .p2pCandRound = "1",
                                        .transportMessageType = "1",
                                        .relayTe = Bytes(6, 0)});
  EXPECT_EQ(childTags(t1), (Tags{"te", "net"}));
  EXPECT_EQ(at(action(t1), "transport-message-type"), "1");
  EXPECT_EQ(at(action(t1), "p2p-cand-round"), "1");
  EXPECT_EQ(at(*binary::getChild(action(t1), "te"), "priority"), "1");
  EXPECT_EQ(at(*binary::getChild(action(t1), "net"), "protocol"), "0");
  const BinaryNode t9 =
      buildTransport({.callId = "CID", .to = kPeer, .callCreator = kCreator, .transportMessageType = "9"});
  EXPECT_EQ(at(*binary::getChild(action(t9), "net"), "protocol"), "<absent>");
}

TEST(VoipStanza, RelayLatencyEncodingAndHeartbeat) {
  EXPECT_EQ(encodeLatency(45), "33554477");
  EXPECT_EQ(encodeLatency(37), "33554469");
  EXPECT_EQ(decodeLatency("33554477"), 45u);
  EXPECT_EQ(decodeLatency("12"), 0u);
  EXPECT_EQ(decodeLatency("junk"), 0u);
  const BinaryNode rl = buildRelayLatency({.callId = "CID",
                                           .to = kPeer,
                                           .callCreator = kCreator,
                                           .latencyMs = 45,
                                           .relayName = "gru1c02",
                                           .address = {1, 2, 3, 4, 5, 6},
                                           .devices = {kPeer}});
  EXPECT_EQ(childTags(rl), (Tags{"te", "destination"}));
  const BinaryNode* te = binary::getChild(action(rl), "te");
  EXPECT_EQ(at(*te, "latency"), "33554477");
  EXPECT_EQ(at(*te, "relay_name"), "gru1c02");
  EXPECT_EQ(content(*te), (Bytes{1, 2, 3, 4, 5, 6}));
  const BinaryNode hb = buildHeartbeat("CALLID", kCreator, "DEADBEEF");
  EXPECT_EQ(at(hb, "to"), "CALLID@call");
  EXPECT_EQ(at(hb, "id"), "DEADBEEF");
  EXPECT_EQ(action(hb).tag, "heartbeat");
}

TEST(VoipStanza, TerminateRejectMute) {
  const BinaryNode term = buildTerminate({.callId = "CID",
                                          .to = kPeer,
                                          .callCreator = kCreator,
                                          .reason = "accepted_elsewhere",
                                          .targetDevices = {kPeer}});
  EXPECT_EQ(at(action(term), "reason"), "accepted_elsewhere");
  EXPECT_EQ(childTags(term), (Tags{"destination"}));
  const BinaryNode rej = buildReject("CID", kPeer, kCreator);
  EXPECT_EQ(action(rej).tag, "reject");
  EXPECT_EQ(at(action(rej), "call-creator"), kCreator);
  const BinaryNode mute = buildMuteV2("CID", kPeer, kCreator, true);
  EXPECT_EQ(action(mute).tag, "mute_v2");
  EXPECT_EQ(at(action(mute), "mute-state"), "1");
}

TEST(VoipStanza, VideoStateShapes) {
  const BinaryNode up = buildVideoState({.callId = "CID",
                                         .to = kPeer,
                                         .callCreator = kCreator,
                                         .wrapperId = "W",
                                         .state = kVideoUpgradeRequestV2,
                                         .dec = "H264",
                                         .deviceOrientation = 0});
  const BinaryNode& v = action(up);
  EXPECT_EQ(v.tag, "video");
  EXPECT_EQ(at(v, "state"), "11");
  EXPECT_EQ(at(v, "voip_settings"), "video");
  EXPECT_EQ(at(v, "dec"), "H264");
  EXPECT_EQ(at(v, "device_orientation"), "0");
  EXPECT_EQ(at(up, "id"), "W");
  const BinaryNode on = buildVideoState(
      {.callId = "CID", .to = kPeer, .callCreator = kCreator, .wrapperId = "W", .state = kVideoEnabled});
  EXPECT_EQ(at(action(on), "voip_settings"), "<absent>");
  EXPECT_EQ(at(action(on), "dec"), "<absent>");
}

TEST(VoipStanza, TypedCallAckPreservesRouting) {
  const BinaryNode original =
      binary::node("call", {{"id", "S1"}, {"from", kPeer}, {"participant", "x@lid"}, {"recipient", "me@lid"}});
  const auto ack = buildTypedCallAck(original, "video");
  ASSERT_TRUE(ack);
  EXPECT_EQ(ack->tag, "ack");
  EXPECT_EQ(at(*ack, "class"), "call");
  EXPECT_EQ(at(*ack, "type"), "video");
  EXPECT_EQ(at(*ack, "id"), "S1");
  EXPECT_EQ(at(*ack, "to"), kPeer);
  EXPECT_EQ(at(*ack, "participant"), "x@lid");
  EXPECT_EQ(at(*ack, "recipient"), "me@lid");
  EXPECT_FALSE(buildTypedCallAck(binary::node("call", {{"from", kPeer}}), "video"));
}

TEST(VoipStanza, RelayParseAndEndpointChoice) {
  using binary::node;
  const Bytes v4a{157, 240, 226, 133, 0x0d, 0x96}, v4b{31, 13, 64, 1, 0x0d, 0x97};
  const BinaryNode relay = node(
      "relay", {{"peer_pid", "2"}},
      std::vector<BinaryNode>{
          node("participant", {{"pid", "1"}, {"jid", "a@lid"}}),
          node("participant", {{"pid", "2"}, {"jid", "b:3@lid"}}),
          node("key", {}, Bytes{'k', 'e', 'y'}),
          node("token", {{"id", "0"}}, Bytes{'t', '0'}),
          node("token", {{"id", "2"}}, Bytes{'t', '2'}),
          node("te2",
               {{"relay_id", "7"}, {"relay_name", "fna1"}, {"token_id", "2"}, {"auth_token_id", "0"}, {"is_fna", "1"}},
               v4a),
          node("te2", {{"relay_id", "8"}, {"relay_name", "out1"}, {"token_id", "0"}, {"auth_token_id", "5"}}, v4b),
          node("te2", {{"relay_id", "9"}, {"relay_name", "v6"}}, Bytes(18, 1)),  // IPv6: skipped
      });
  const BinaryNode offer = node("offer", {}, std::vector<BinaryNode>{node("audio"), relay});
  const auto rd = findRelay(offer);
  ASSERT_TRUE(rd);
  EXPECT_EQ(std::string(rd->key.begin(), rd->key.end()), "key");
  ASSERT_EQ(rd->tokens.size(), 3u);
  EXPECT_EQ(rd->tokens[2], (Bytes{'t', '2'}));
  EXPECT_TRUE(rd->tokens[1].empty());
  EXPECT_EQ(rd->peerJid, "b:3@lid");
  ASSERT_EQ(rd->endpoints.size(), 2u);
  EXPECT_EQ(rd->endpoints[0].ipv4, 0x9df0e285u);
  EXPECT_EQ(rd->endpoints[0].port, 3478);
  EXPECT_TRUE(rd->endpoints[0].fna);
  EXPECT_EQ(chooseEndpoint(*rd, true)->relayName, "fna1");
  EXPECT_EQ(chooseEndpoint(*rd, false)->relayName, "out1");
  EXPECT_FALSE(findRelay(node("offer")));
}

TEST(VoipStanza, VoipSettingsSelectTheCodec) {
  const auto empty = parseVoipSettings("");
  ASSERT_TRUE(empty);
  EXPECT_TRUE(empty->useMlow);
  EXPECT_FALSE(empty->present);
  const auto opus =
      parseVoipSettings(R"({"encode":{"use_mlow_codec_v1":"false","frame_ms":"60"},"rc":{"target_bitrate":"24000"}})");
  ASSERT_TRUE(opus);
  EXPECT_FALSE(opus->useMlow);
  EXPECT_EQ(opus->frameMs, 60);
  EXPECT_EQ(opus->targetBitrate, 24000);
  EXPECT_TRUE(opus->present);
  EXPECT_TRUE(parseVoipSettings(R"({"encode":{"use_mlow_codec_v1":"true"}})")->useMlow);
  EXPECT_FALSE(parseVoipSettings("{not json"));
}

TEST(VoipStanza, CapabilityBitThreeStates) {
  const Bytes mlow(kCapabilityOffer.begin(), kCapabilityOffer.end());
  const Bytes opus(kCapabilityOpusOffer.begin(), kCapabilityOpusOffer.end());
  EXPECT_EQ(capabilityBit(1, mlow, kCapabilityIndexMlow), CapabilityBit::Set);
  EXPECT_EQ(capabilityBit(1, opus, kCapabilityIndexMlow), CapabilityBit::Clear);
  EXPECT_EQ(capabilityBit(1, {}, kCapabilityIndexMlow), CapabilityBit::Clear);
  EXPECT_EQ(capabilityBit(0, mlow, kCapabilityIndexMlow), CapabilityBit::Clear);
  EXPECT_EQ(capabilityBit(std::nullopt, mlow, kCapabilityIndexMlow), CapabilityBit::Clear);
  Bytes otherVersion = mlow;
  otherVersion[0] = 0;
  EXPECT_EQ(capabilityBit(1, otherVersion, kCapabilityIndexMlow), CapabilityBit::Clear);
  Bytes truncated(mlow.begin(), mlow.begin() + 5);  // declares 5 mask bytes, carries 3
  EXPECT_EQ(capabilityBit(1, truncated, kCapabilityIndexMlow), CapabilityBit::Clear);
  // From a node: no <capability> child is Unknown.
  using binary::node;
  EXPECT_EQ(peerCapabilityBit(node("accept"), kCapabilityIndexMlow), CapabilityBit::Unknown);
  EXPECT_EQ(peerCapabilityBit(node("accept", {}, std::vector<BinaryNode>{node("capability", {{"ver", "1"}}, mlow)}),
                              kCapabilityIndexMlow),
            CapabilityBit::Set);
  EXPECT_EQ(peerCapabilityBit(node("accept", {}, std::vector<BinaryNode>{node("capability", {{"ver", "x"}}, mlow)}),
                              kCapabilityIndexMlow),
            CapabilityBit::Clear);
}

TEST(VoipStanza, EndedOfferIsNotACall) {
  using binary::node;
  EXPECT_TRUE(isEndedOffer(node("offer", {{"is_call_ended", "1"}})));
  EXPECT_TRUE(isEndedOffer(node("offer", {{"terminate_reason", "accepted_elsewhere"}})));
  EXPECT_FALSE(isEndedOffer(node("offer", {{"call-id", "X"}})));
}
