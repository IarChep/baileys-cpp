#include "packet_script.h"

#include <gtest/gtest.h>

#include "sctp/crc32c.h"

namespace wa::sctp::test {
namespace {

void put16(Bytes& b, uint16_t v) {
  b.push_back(static_cast<uint8_t>(v >> 8));
  b.push_back(static_cast<uint8_t>(v));
}
void put32(Bytes& b, uint32_t v) {
  for (int s = 24; s >= 0; s -= 8) b.push_back(static_cast<uint8_t>(v >> s));
}
// TLVs back to back, each but the last padded to 4 bytes (§3.2.1).
void putTlvs(Bytes& b, const std::vector<Bytes>& tlvs) {
  for (size_t i = 0; i < tlvs.size(); ++i) {
    b.insert(b.end(), tlvs[i].begin(), tlvs[i].end());
    if (i + 1 < tlvs.size()) b.resize((b.size() + 3) & ~size_t{3}, 0);
  }
}
Chunk initLike(ChunkType type, uint32_t tag, uint16_t os, uint16_t is, uint32_t tsn, const std::vector<Bytes>& params,
               uint32_t arwnd) {
  Chunk c{type, 0, {}};
  put32(c.value, tag);
  put32(c.value, arwnd);
  put16(c.value, os);
  put16(c.value, is);
  put32(c.value, tsn);
  putTlvs(c.value, params);
  return c;
}
const char* name(ChunkType t) {
  switch (t) {
    case ChunkType::Data: return "DATA";
    case ChunkType::Init: return "INIT";
    case ChunkType::InitAck: return "INIT_ACK";
    case ChunkType::Sack: return "SACK";
    case ChunkType::Heartbeat: return "HEARTBEAT";
    case ChunkType::HeartbeatAck: return "HEARTBEAT_ACK";
    case ChunkType::Abort: return "ABORT";
    case ChunkType::Shutdown: return "SHUTDOWN";
    case ChunkType::ShutdownAck: return "SHUTDOWN_ACK";
    case ChunkType::Error: return "ERROR";
    case ChunkType::CookieEcho: return "COOKIE_ECHO";
    case ChunkType::CookieAck: return "COOKIE_ACK";
    case ChunkType::ShutdownComplete: return "SHUTDOWN_COMPLETE";
    default: return "chunk";
  }
}
double ms(Clock::duration d) { return std::chrono::duration<double, std::milli>(d).count(); }

}  // namespace

Bytes tlv(uint16_t type, const Bytes& value) {
  Bytes b;
  put16(b, type);
  put16(b, static_cast<uint16_t>(4 + value.size()));
  b.insert(b.end(), value.begin(), value.end());
  return b;
}

Chunk init(uint32_t tag, uint16_t os, uint16_t is, uint32_t tsn, const std::vector<Bytes>& params, uint32_t arwnd) {
  return initLike(ChunkType::Init, tag, os, is, tsn, params, arwnd);
}
Chunk initAck(uint32_t tag, uint16_t os, uint16_t is, uint32_t tsn, const std::vector<Bytes>& params, uint32_t arwnd) {
  return initLike(ChunkType::InitAck, tag, os, is, tsn, params, arwnd);
}
Bytes stateCookie4() { return tlv(kParamStateCookie, {0xc0, 0x0c, 0x1e, 0x00}); }
Chunk cookieEcho(const Bytes& cookie) { return {ChunkType::CookieEcho, 0, cookie}; }
Chunk cookieAck() { return {ChunkType::CookieAck, 0, {}}; }
Chunk shutdown(uint32_t cumTsn) {
  Chunk c{ChunkType::Shutdown, 0, {}};
  put32(c.value, cumTsn);
  return c;
}
Chunk shutdownAck() { return {ChunkType::ShutdownAck, 0, {}}; }
Chunk shutdownComplete(bool t) { return {ChunkType::ShutdownComplete, t ? kFlagT : uint8_t{0}, {}}; }
Chunk abortChunk(bool t, const std::vector<Bytes>& causes) {
  Chunk c{ChunkType::Abort, t ? kFlagT : uint8_t{0}, {}};
  putTlvs(c.value, causes);
  return c;
}
Chunk data(uint32_t tsn, uint16_t sid, uint16_t ssn, uint32_t ppid, const Bytes& payload, uint8_t flags) {
  Chunk c{ChunkType::Data, flags, {}};
  put32(c.value, tsn);
  put16(c.value, sid);
  put16(c.value, ssn);
  put32(c.value, ppid);
  c.value.insert(c.value.end(), payload.begin(), payload.end());
  return c;
}
Chunk sack(uint32_t cumTsn, uint32_t arwnd, const std::vector<GapBlock>& gaps, const std::vector<uint32_t>& dups) {
  Chunk c{ChunkType::Sack, 0, {}};
  put32(c.value, cumTsn);
  put32(c.value, arwnd);
  put16(c.value, static_cast<uint16_t>(gaps.size()));
  put16(c.value, static_cast<uint16_t>(dups.size()));
  for (const GapBlock& g : gaps) {
    put16(c.value, g.start);
    put16(c.value, g.end);
  }
  for (uint32_t d : dups) put32(c.value, d);
  return c;
}
Chunk heartbeat(const Bytes& info) { return {ChunkType::Heartbeat, 0, tlv(kParamHeartbeatInfo, info)}; }
Chunk errorChunk(const std::vector<Bytes>& causes) {
  Chunk c{ChunkType::Error, 0, {}};
  putTlvs(c.value, causes);
  return c;
}

std::vector<std::pair<uint16_t, Bytes>> tlvsOf(std::span<const uint8_t> bytes) {
  std::vector<std::pair<uint16_t, Bytes>> out;
  const auto n = countTlvs(bytes);
  if (!n) {
    ADD_FAILURE() << "malformed TLV list";
    return out;
  }
  for (const ParamView& p : ParamRange(bytes, *n)) out.emplace_back(p.type, Bytes(p.value.begin(), p.value.end()));
  return out;
}

std::optional<Bytes> initParam(const Chunk& c, uint16_t type) {
  const auto v = InitChunkView::parse(c.view());
  if (!v) return std::nullopt;
  for (const ParamView& p : v->params)
    if (p.type == type) return Bytes(p.value.begin(), p.value.end());
  return std::nullopt;
}

const Chunk& Sent::chunk(size_t i) const {
  static const Chunk kNone{};
  return i < chunks.size() ? chunks[i] : kNone;
}

PacketScript::PacketScript(const Options& options)
    : opt_(options),
      now_(Clock::time_point{} + std::chrono::hours(1)),
      assoc_(options, Callbacks{
                          .onConnected =
                              [this] {
                                connected = true;
                                ++connectedCount;
                              },
                          .onMessage =
                              [this](uint16_t stream, Ppid ppid, std::span<const uint8_t> data) {
                                messages.push_back(
                                    {stream, static_cast<uint32_t>(ppid), false, Bytes(data.begin(), data.end())});
                              },
                          .onAborted = [this](Error, std::string_view why) { aborted = std::string(why); },
                          .onClosed = [this] { closed = true; },
                      }) {}

void PacketScript::connect() { assoc_.connect(now_); }
void PacketScript::shutdown() { assoc_.shutdown(now_); }

void PacketScript::inject(const std::vector<Chunk>& chunks, std::optional<uint32_t> vtag, bool badCrc) {
  pump();
  if (!vtag) {
    const Chunk& first = chunks.front();
    const bool t =
        (first.type == ChunkType::Abort || first.type == ChunkType::ShutdownComplete) && first.flags & kFlagT;
    vtag = first.type == ChunkType::Init ? 0 : t ? peerTag : localTag;
  }
  for (const Chunk& c : chunks) {
    const auto v = InitChunkView::parse(c.view());
    if (!v) continue;
    if (c.type == ChunkType::Init) {
      lastInitTag = v->initiateTag;
      if (!connected) peerTag = v->initiateTag;
    } else if (c.type == ChunkType::InitAck) {
      peerTag = v->initiateTag;
    }
  }
  PacketBuilder b(opt_.remotePort, opt_.localPort, *vtag);
  for (const Chunk& c : chunks) EXPECT_TRUE(b.addRaw(c.type, c.flags, c.value));
  Bytes p = b.finish();
  if (badCrc) p[8] ^= 1;
  assoc_.handleInbound(p, now_);
}

void PacketScript::injectBody(uint32_t vtag, const Bytes& chunkBytes) {
  pump();
  Bytes p;
  put16(p, opt_.remotePort);
  put16(p, opt_.localPort);
  put32(p, vtag);
  put32(p, 0);
  p.insert(p.end(), chunkBytes.begin(), chunkBytes.end());
  const uint32_t crc = crc32c(p);
  for (int i = 0; i < 4; ++i) p[8 + static_cast<size_t>(i)] = static_cast<uint8_t>(crc >> (8 * i));
  assoc_.handleInbound(p, now_);
}

void PacketScript::echoCookie(const std::vector<Chunk>& bundled) {
  localTag = lastInitAckTag;
  std::vector<Chunk> chunks{cookieEcho(lastCookie)};
  chunks.insert(chunks.end(), bundled.begin(), bundled.end());
  inject(chunks);
}

void PacketScript::pump() {
  Bytes buf(opt_.mtu);
  while (const size_t n = assoc_.pollOutbound(buf, now_)) {
    Sent s{now_, Bytes(buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(n)), {}, {}};
    const auto p = PacketView::parse(s.bytes, true);
    if (!p) {
      ADD_FAILURE() << "the association sent a malformed packet of " << n << " bytes";
      continue;
    }
    s.header = p->header();
    for (const ChunkView& c : p->chunks()) s.chunks.push_back({c.type, c.flags, Bytes(c.value.begin(), c.value.end())});
    EXPECT_EQ(s.header.srcPort, opt_.localPort);
    EXPECT_EQ(s.header.dstPort, opt_.remotePort);
    const Chunk& first = s.chunk();
    if (first.type == ChunkType::Init) {
      EXPECT_EQ(s.header.vtag, 0u) << "INIT";
      const auto v = InitChunkView::parse(first.view());
      localTag = v->initiateTag;
      ourInitialTsn = v->initialTsn;
    } else if (first.type == ChunkType::InitAck) {
      const auto v = InitChunkView::parse(first.view());
      EXPECT_EQ(s.header.vtag, lastInitTag) << "INIT_ACK must carry the INIT's initiate tag";
      lastInitAckTag = v->initiateTag;
      if (!connected) ourInitialTsn = v->initialTsn;
      if (auto c = initParam(first, kParamStateCookie)) lastCookie = *c;
    } else if (first.type == ChunkType::Abort && !(first.flags & kFlagT)) {
      // An ABORT answering an INIT carries that INIT's tag (§3.3.2, §5.2.2).
      EXPECT_TRUE(s.header.vtag == peerTag || s.header.vtag == lastInitTag)
          << "ABORT carries the wrong verification tag";
    } else if (!((first.type == ChunkType::Abort || first.type == ChunkType::ShutdownComplete) &&
                 first.flags & kFlagT)) {
      EXPECT_EQ(s.header.vtag, peerTag) << name(first.type) << " carries the wrong verification tag";
    }
    queue_.push_back(std::move(s));
  }
}

Sent PacketScript::expect(ChunkType type, Clock::duration after, Clock::duration tolerance) {
  const auto target = now_ + after;
  for (;;) {
    pump();
    if (!queue_.empty()) {
      Sent s = std::move(queue_.front());
      queue_.pop_front();
      EXPECT_EQ(s.chunk().type, type) << "expected " << name(type) << ", got " << name(s.chunk().type);
      EXPECT_LE(std::chrono::abs(s.at - target), tolerance)
          << name(type) << " sent at +" << ms(s.at - (target - after)) << " ms, expected +" << ms(after) << " ms";
      return s;
    }
    const auto next = assoc_.nextTimeout();
    if (!next || *next > target + tolerance) {
      ADD_FAILURE() << "expected " << name(type) << " at +" << ms(after) << " ms, nothing sent";
      now_ = target;
      return {};
    }
    now_ = std::max(now_, *next);
    assoc_.handleTimeout(now_);
  }
}

void PacketScript::advance(Clock::duration d) {
  const auto target = now_ + d;
  for (;;) {
    pump();
    const auto next = assoc_.nextTimeout();
    if (!next || *next > target) break;
    now_ = std::max(now_, *next);
    assoc_.handleTimeout(now_);
  }
  now_ = target;
}

void PacketScript::discardSent() {
  pump();
  queue_.clear();
}

void PacketScript::expectNothingFor(Clock::duration d) {
  advance(d);
  pump();
  for (const Sent& s : queue_) ADD_FAILURE() << "unexpected " << name(s.chunk().type);
  queue_.clear();
}

void PacketScript::establishActive(uint32_t peerTsn) {
  connect();
  expect(ChunkType::Init);
  inject(initAck(2, 1, 1, peerTsn, {stateCookie4()}));
  expect(ChunkType::CookieEcho);
  inject(cookieAck());
  EXPECT_TRUE(connected);
}

void PacketScript::establishPassive(uint32_t peerTsn) {
  inject(init(1, 1, 1, peerTsn));
  expect(ChunkType::InitAck);
  echoCookie();
  expect(ChunkType::CookieAck);
  EXPECT_TRUE(connected);
}

}  // namespace wa::sctp::test
