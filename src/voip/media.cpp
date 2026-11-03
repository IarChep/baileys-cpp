#include "voip/media.h"

#include <mbedtls/platform_util.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>

#include "crypto/cipher.h"
#include "logger.h"
#include "utils/wrapping.h"
#include "voip/h264.h"
#include "voip/keys.h"
#include "voip/relay.h"
#include "voip/rtcp.h"
#include "voip/rtp.h"
#include "voip/stun.h"

namespace wa::voip {

using Clock = std::chrono::steady_clock;
using std::chrono::milliseconds;

namespace {

constexpr auto kFrameInterval = milliseconds(60);
constexpr auto kKeepaliveInterval = milliseconds(1000);
constexpr auto kSenderReportInterval = milliseconds(1500);
constexpr auto kPliInterval = milliseconds(500);
constexpr uint32_t kMaxPlayoutGap = 2 * kAudioSampleRate;  // samples

template <size_t N>
std::array<uint8_t, N> randomArray() {
  const Bytes r = crypto::randomBytes(N);
  std::array<uint8_t, N> a{};
  std::copy(r.begin(), r.end(), a.begin());
  return a;
}

uint64_t wallMs() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
}

int16_t toPcm16(float x) {
  if (!std::isfinite(x)) return 0;
  return static_cast<int16_t>(std::lround(std::clamp(x, -1.0f, 1.0f) * 32767.0f));
}

// A peer device answered or was elected: the loop picks the new receive keys up.
struct RekeySlot {
  std::mutex mu;
  std::optional<std::string> peer;
};

class MediaLoop {
 public:
  MediaLoop(MediaParams p, RekeySlot& rekey) : p_(std::move(p)), rekey_(rekey) {}
  ~MediaLoop() { mbedtls_platform_zeroize(p_.callKey.data(), p_.callKey.size()); }

  void run(const std::stop_token& stop) {
    if (const char* failure = loop(stop); failure && !stop.stop_requested() && p_.onEnded) p_.onEnded(failure);
  }

 private:
  const char* loop(const std::stop_token& stop) {
    const RelayEndpoint* ep = chooseEndpoint(p_.relay, p_.inbound);
    if (!ep || ep->tokenId >= p_.relay.tokens.size() || p_.relay.tokens[ep->tokenId].empty() || p_.relay.key.empty())
      return "relay_unusable";
    net::sock::Address addr;
    addr.ip[0] = static_cast<uint8_t>(ep->ipv4 >> 24);
    addr.ip[1] = static_cast<uint8_t>(ep->ipv4 >> 16);
    addr.ip[2] = static_cast<uint8_t>(ep->ipv4 >> 8);
    addr.ip[3] = static_cast<uint8_t>(ep->ipv4);
    addr.port = ep->port;
    const auto deadline = Clock::now() + p_.relayTimeout;
    ch_ = RelayChannel::connect(addr, p_.relayTimeout, stop);
    if (!ch_) return "relay_timeout";

    const std::string self = participantId(p_.selfLid);
    ssrc_ = deriveSsrc(p_.callId, self, kSlotAudio);
    pipe_.emplace(p_.callKey, p_.selfLid, p_.peerLid, ssrc_, static_cast<uint32_t>(kAudioFrameSamples));
    // video: a stream of its own (SSRC, sequence, ROC) under the same keys
    videoSsrc_ = deriveSsrc(p_.callId, self, kSlotVideo);
    videoPipe_.emplace(p_.callKey, p_.selfLid, p_.peerLid, videoSsrc_, 0);
    videoStream_.emplace(videoSsrc_);
    srtcpSend_ = deriveE2eSrtcpKeys(p_.callKey, self);
    srtcpRecv_ = deriveE2eSrtcpKeys(p_.callKey, participantId(p_.peerLid));
    cname_ = buildWhatsappCname(randomArray<12>());

    // The allocate and a WhatsApp ping go first, before any RTP: the relay bridges
    // nothing until consent (ping -> pong) is up. Both repeat every second; binding
    // requests are never sent (they flip the relay into ICE-consent mode).
    allocate_ = buildWasmAllocate(randomArray<12>(), p_.relay.tokens[ep->tokenId], xorRelayEndpoint(ep->ipv4, ep->port),
                                  deriveRelayStreamSsrcs(p_.callId, self), p_.relay.key);
    keepalive();

    auto now = Clock::now();
    auto nextFrame = now, nextKeepalive = now + kKeepaliveInterval, nextReport = now + kSenderReportInterval;
    while (!stop.stop_requested()) {
      applyRekey();
      now = Clock::now();
      if (!heard_ && now >= deadline) return "relay_timeout";
      if (ch_->closed()) return "relay_closed";
      sendVideo();  // one access unit per turn at most: audio keeps its deadlines
      if (now >= nextFrame) {
        sendFrame();
        // behind by more than a frame (a slow source or sink): skip, don't burst
        nextFrame = now - nextFrame > kFrameInterval ? now + kFrameInterval : nextFrame + kFrameInterval;
      }
      if (now >= nextKeepalive) {
        keepalive();
        nextKeepalive += kKeepaliveInterval;
      }
      if (now >= nextReport) {
        senderReport();
        nextReport += kSenderReportInterval;
      }
      auto until = std::min({nextFrame, nextKeepalive, nextReport});
      if (!heard_) until = std::min(until, deadline);
      const auto wait = std::chrono::ceil<milliseconds>(std::max(until - Clock::now(), Clock::duration::zero()));
      if (auto packet = ch_->recv(std::min(wait, milliseconds(20)))) onPacket(*packet);
    }
    return nullptr;
  }

  void keepalive() {
    ch_->send(allocate_);
    const auto ping = buildPing(randomArray<12>());
    ch_->send(ping);
  }

  void sendFrame() {
    std::array<float, kAudioFrameSamples> frame{};
    const auto call = p_.call.lock();
    // silence until there is a source: the relay bridges nothing before it sees our stream
    if (call && !call->muted())
      if (auto source = call->source(); source && !source->read(frame)) frame.fill(0.0f);
    std::array<int16_t, kAudioFrameSamples> pcm;
    std::ranges::transform(frame, pcm.begin(), toPcm16);
    const AudioCodec codec = call ? call->codec() : AudioCodec::Mlow;
    if (!encoder_ || encoderCodec_ != codec) {
      encoder_ = makeAudioEncoder(codec);
      encoderCodec_ = codec;
    }
    if (!encoder_) return;  // Opus in a build without libopus
    std::array<uint8_t, kMaxAudioPayload> out;
    if (const size_t n = encoder_->encode(pcm, out)) ch_->send(pipe_->protectAudio(std::span(out).first(n)));
  }

  void senderReport() {
    const auto report = reception_.report(wallMs());
    const Bytes plain =
        buildSenderReportWithSdes(ssrc_, pipe_->stats(), wallMs(), cname_, report ? &*report : nullptr, false);
    sendSrtcp(ssrc_, srtcpIndex_, plain);
    if (videoSent_)  // WhatsApp's feedback profile bit on video RTCP
      sendSrtcp(videoSsrc_, srtcpVideoIndex_,
                buildSenderReportWithSdes(videoSsrc_, videoPipe_->stats(), wallMs(), cname_, nullptr, true));
  }

  void sendSrtcp(uint32_t sender, uint32_t& index, std::span<const uint8_t> plain) {
    ch_->send(protectSrtcp(srtcpSend_, sender, index, plain));
    index = utils::wrappingAdd(index, 1u) & 0x7fffffffu;  // 31-bit SRTCP index, per sender
  }

  void sendVideo() {
    const auto call = p_.call.lock();
    auto au = call ? call->takeVideo() : std::nullopt;
    if (!au) return;
    const uint8_t frameInfo = static_cast<uint8_t>((au->idr ? kVideoFrameInfoIdr : 0) | (call->videoOrientation() & 3));
    const auto payloads = packetizeAu(au->annexB);
    for (size_t i = 0; i < payloads.size(); ++i)
      ch_->send(videoPipe_->protectRtp(videoStream_->next(i + 1 == payloads.size(), frameInfo, au->strideTicks),
                                       payloads[i]));
    videoSent_ = videoSent_ || !payloads.empty();
  }

  void onPacket(std::span<const uint8_t> packet) {
    heard_ = true;
    switch (classify(packet)) {
      case PacketKind::Stun:
        // consent freshness (RFC 7675): the relay drops the binding without an answer
        if (stunType(packet) == kStunBindingRequest)
          if (auto reply = bindingSuccessFor(packet, p_.relay.key)) ch_->send(*reply);
        break;
      case PacketKind::Rtcp: onRtcp(packet); break;
      case PacketKind::Rtp: onRtp(packet); break;
      case PacketKind::Other: break;
    }
  }

  void onRtcp(std::span<const uint8_t> packet) {
    if (packet.size() < 8) return;
    const uint32_t sender =
        uint32_t{packet[4]} << 24 | uint32_t{packet[5]} << 16 | uint32_t{packet[6]} << 8 | packet[7];
    auto plain = unprotectSrtcp(srtcpRecv_, sender, packet);
    if (!plain) return;
    // each sender's index only grows: anything else is a replay
    if (auto last = lastSrtcpIndex_.find(sender); last != lastSrtcpIndex_.end() && plain->second <= last->second)
      return;
    if (lastSrtcpIndex_.size() < 16 || lastSrtcpIndex_.contains(sender))  // a 1:1 call has two senders
      lastSrtcpIndex_[sender] = plain->second;
    if (auto sr = parseSenderReportTiming(plain->first))
      reception_.observeSenderReport(sr->senderSsrc, sr->ntpSeconds, sr->ntpFraction, wallMs());
    if (requestsKeyframe(plain->first, videoSsrc_))  // the peer lost our video
      if (const auto call = p_.call.lock()) call->requestKeyframe();
  }

  void onRtp(std::span<const uint8_t> packet) {
    // route before unprotect: both streams share the keys, and each keeps its own ROC and replay window
    const auto clear = parseRtpHeader(packet);
    if (!clear) return;
    const uint8_t pt = clear->payloadType;
    if (seenPayloadTypes_.insert(pt).second)  // once per type and call: what the peer actually sends
      log::info("voip: call " + p_.callId + ": inbound RTP payload type " + std::to_string(pt) +
                (pt == kPayloadTypeH264   ? " (video)"
                 : isAudioPayloadType(pt) ? " (audio)"
                                          : " (ignored)"));
    if (pt == kPayloadTypeH264) return onVideo(packet);
    if (!isAudioPayloadType(pt)) return;  // app data (119), ...: not ported, and kept off the audio ROC
    auto media = pipe_->unprotect(packet);
    if (!media) {  // forged, replayed or keyed for another device
      if (!audioAuthFailureLogged_) log::warn("voip: call " + p_.callId + ": inbound audio failed authentication");
      audioAuthFailureLogged_ = true;
      return;
    }
    const auto& [header, payload] = *media;
    // Opus on 111 counts its timestamps at 48 kHz; everything below runs on the call's 16 kHz
    const bool opus48k = pt == kPayloadTypeOpus48k;
    const uint32_t timestamp = opus48k ? header.timestamp / 3 : header.timestamp;
    reception_.observe(header.ssrc, header.seq, header.timestamp, wallMs(),
                       opus48k ? 48000 : static_cast<uint32_t>(kAudioSampleRate));

    std::optional<uint32_t> span;
    if (lastSsrc_ != header.ssrc) {
      probe_.streamRestarted();
    } else if (const uint32_t d = utils::wrappingSub(timestamp, lastTimestamp_); d != 0 && d < 0x80000000u) {
      span = d;
    }
    if (!lastSsrc_ || lastSsrc_ != header.ssrc || span) {
      lastSsrc_ = header.ssrc;
      lastTimestamp_ = timestamp;
    }
    const auto call = p_.call.lock();
    AudioCodec codec = probed_.value_or(call ? call->codec() : AudioCodec::Mlow);
    if (opus48k) {
      codec = AudioCodec::Opus;  // RFC 7587 Opus by its payload type
    } else if (auto switched = probe_.observe(payload, codec, span, kAudioSampleRate, kAudioFrameSamples)) {
      codec = *(probed_ = switched);  // Desktop clients outside the MLow rollout send Opus on an MLow call
    }
    if (!decoder_ || decoderCodec_ != codec) {
      decoder_ = makeAudioDecoder(codec);
      decoderCodec_ = codec;
    }
    if (!decoder_) return;
    decoder_->setRedundancy(pt == kPayloadTypeMlowRed);
    std::array<int16_t, kMaxAudioPacketSamples> pcm;
    const size_t n = decoder_->decode(payload, pcm);
    std::array<float, kMaxAudioPacketSamples> samples;
    std::ranges::transform(std::span(pcm).first(n), samples.begin(), [](int16_t s) { return s / 32768.0f; });
    const auto sink = call ? call->sink() : nullptr;
    playout_.push(timestamp, std::span(samples).first(n), sink.get());
    if (!active_) {
      active_ = true;
      if (p_.onActive) p_.onActive();
    }
  }

  void onVideo(std::span<const uint8_t> packet) {
    auto media = videoPipe_->unprotect(packet);
    if (!media) return;
    const auto& [header, payload] = *media;
    const auto r = depacketizer_.push(header.seq, header.timestamp, header.marker, payload);
    if (const auto call = p_.call.lock(); call && !r.accessUnits.empty()) {
      call->peerVideoSeen();
      const auto ext = parseVideoExtension(header);
      const int rotation = ext ? videoRotation(ext->mediaFrameInfo) : 0;
      if (auto sink = call->videoSink())
        for (const auto& au : r.accessUnits) sink->write({au.annexB, au.timestamp, rotation, auHasIdr(au.annexB)});
    }
    // a lost packet broke the picture: ask for a keyframe, again every kPliInterval while it does not come
    if (r.keyframeNeeded || depacketizer_.waitingForKeyframe()) sendPli(header.ssrc);
  }

  void sendPli(uint32_t mediaSsrc) {
    const auto now = Clock::now();
    if (lastPli_ && now - *lastPli_ < kPliInterval) return;
    lastPli_ = now;
    sendSrtcp(videoSsrc_, srtcpVideoIndex_, buildPli(videoSsrc_, mediaSsrc, true));
  }

  void applyRekey() {
    std::optional<std::string> peer;
    {
      std::lock_guard<std::mutex> lk(rekey_.mu);
      peer.swap(rekey_.peer);
    }
    if (!peer || !pipe_) return;
    p_.peerLid = *peer;
    pipe_->rekeyRecv(p_.callKey, p_.peerLid);
    videoPipe_->rekeyRecv(p_.callKey, p_.peerLid);
    srtcpRecv_ = deriveE2eSrtcpKeys(p_.callKey, participantId(p_.peerLid));
    lastSrtcpIndex_.clear();
  }

  MediaParams p_;
  RekeySlot& rekey_;
  std::unique_ptr<RelayChannel> ch_;
  Bytes allocate_;
  uint32_t ssrc_ = 0;
  std::optional<MediaPipeline> pipe_;
  SrtpKeys srtcpSend_{}, srtcpRecv_{};
  uint32_t srtcpIndex_ = 1;
  std::map<uint32_t, uint32_t> lastSrtcpIndex_;  // per sender SSRC
  uint32_t videoSsrc_ = 0, srtcpVideoIndex_ = 1;
  std::optional<MediaPipeline> videoPipe_;
  std::optional<VideoRtpStream> videoStream_;
  H264Depacketizer depacketizer_;
  std::optional<Clock::time_point> lastPli_;
  bool videoSent_ = false;
  std::set<uint8_t> seenPayloadTypes_;
  bool audioAuthFailureLogged_ = false;
  std::array<uint8_t, kCnameLen> cname_{};
  ReceptionStats reception_;
  std::unique_ptr<AudioEncoder> encoder_;
  AudioCodec encoderCodec_ = AudioCodec::Mlow;
  std::unique_ptr<AudioDecoder> decoder_;
  AudioCodec decoderCodec_ = AudioCodec::Mlow;
  InboundCodecProbe probe_;
  std::optional<AudioCodec> probed_;
  std::optional<uint32_t> lastSsrc_;
  uint32_t lastTimestamp_ = 0;
  Playout playout_;
  bool heard_ = false, active_ = false;
};

class RelayMedia final : public CallMedia {
 public:
  explicit RelayMedia(MediaParams p)
      : rekey_(std::make_shared<RekeySlot>()),
        thread_([p = std::move(p), rekey = rekey_](std::stop_token stop) mutable {
          try {
            MediaLoop(std::move(p), *rekey).run(stop);
          } catch (const std::exception& e) {
            log::error(std::string("voip: media: ") + e.what());
          }
        }) {}
  ~RelayMedia() override {
    thread_.request_stop();
    if (thread_.get_id() == std::this_thread::get_id()) thread_.detach();  // ended from its own sink
  }
  void rekeyPeer(const std::string& peerLid) override {
    std::lock_guard<std::mutex> lk(rekey_->mu);
    rekey_->peer = peerLid;
  }

 private:
  std::shared_ptr<RekeySlot> rekey_;  // shared: a detached thread outlives this
  std::jthread thread_;
};

}  // namespace

std::unique_ptr<CallMedia> startRelayMedia(MediaParams params) {
  return std::make_unique<RelayMedia>(std::move(params));
}

void Playout::push(uint32_t timestamp, std::span<const float> pcm, AudioSink* sink) {
  if (havePending_) {
    const uint32_t delta = utils::wrappingSub(timestamp, pendingTs_);
    if (delta == 0 || delta > kMaxPlayoutGap) {
      fifo_.clear();  // a restart, a repeat or a reorder: start over
      started_ = false;
    } else {
      // the pending packet spans up to this one: pad a short one, cut an overlap
      const size_t span = std::min<size_t>(delta, std::max(pending_.size(), kAudioFrameSamples));
      const size_t keep = std::min(span, pending_.size());
      fifo_.insert(fifo_.end(), pending_.begin(), pending_.begin() + static_cast<ptrdiff_t>(keep));
      fifo_.insert(fifo_.end(), span - keep, 0.0f);
    }
  }
  pending_.assign(pcm.begin(), pcm.end());
  pendingTs_ = timestamp;
  havePending_ = true;
  if (!sink) {
    fifo_.clear();
    started_ = false;
    return;
  }
  if (!started_ && fifo_.size() < 2 * kAudioFrameSamples) return;
  started_ = true;
  std::array<float, kAudioFrameSamples> frame;
  while (fifo_.size() >= kAudioFrameSamples) {
    std::copy_n(fifo_.begin(), kAudioFrameSamples, frame.begin());
    fifo_.erase(fifo_.begin(), fifo_.begin() + kAudioFrameSamples);
    sink->write(frame);
  }
}

}  // namespace wa::voip
