#include "sctp/wire.h"

#include "sctp/crc32c.h"

namespace wa::sctp {
namespace {

uint16_t get16(const uint8_t* p) noexcept { return static_cast<uint16_t>(static_cast<unsigned>(p[0]) << 8 | p[1]); }
uint32_t get32(const uint8_t* p) noexcept {
  return uint32_t{p[0]} << 24 | uint32_t{p[1]} << 16 | uint32_t{p[2]} << 8 | p[3];
}
size_t padded(size_t n) noexcept { return (n + 3) & ~size_t{3}; }

}  // namespace

GapBlock decodeGap(const uint8_t* p) { return {get16(p), get16(p + 2)}; }
uint32_t decodeU32(const uint8_t* p) { return get32(p); }

std::optional<size_t> countTlvs(std::span<const uint8_t> bytes) noexcept {
  size_t n = 0;
  for (size_t at = 0; at < bytes.size(); ++n) {
    if (bytes.size() - at < 4) return std::nullopt;
    const size_t len = get16(bytes.data() + at + 2);
    if (len < 4 || len > bytes.size() - at) return std::nullopt;
    at += std::min(padded(len), bytes.size() - at);
  }
  return n;
}

template <>
ChunkView TlvRange<ChunkView, 4>::iterator::operator*() const {
  const size_t len = get16(rest_.data() + 2);
  return {static_cast<ChunkType>(rest_[0]), rest_[1], rest_.subspan(4, len - 4)};
}
template <>
ParamView TlvRange<ParamView, 4>::iterator::operator*() const {
  const size_t len = get16(rest_.data() + 2);
  return {get16(rest_.data()), rest_.subspan(4, len - 4)};
}
template <class View, size_t H>
typename TlvRange<View, H>::iterator& TlvRange<View, H>::iterator::operator++() {
  const size_t len = get16(rest_.data() + 2);
  rest_ = rest_.subspan(std::min(padded(len), rest_.size()));
  return *this;
}
template class TlvRange<ChunkView, 4>;
template class TlvRange<ParamView, 4>;

std::optional<PacketView> PacketView::parse(std::span<const uint8_t> p, bool verifyCrc) noexcept {
  if (p.size() < 12) return std::nullopt;
  PacketView v;
  v.header_.srcPort = get16(p.data());
  v.header_.dstPort = get16(p.data() + 2);
  v.header_.vtag = get32(p.data() + 4);
  // The CRC32C is carried little-endian (RFC 9260 Appendix A).
  v.header_.checksum = uint32_t{p[8]} | uint32_t{p[9]} << 8 | uint32_t{p[10]} << 16 | uint32_t{p[11]} << 24;
  const auto body = p.subspan(12);
  const auto count = countTlvs(body);
  if (!count) return std::nullopt;
  if (verifyCrc) {
    // CRC over the packet with a zero checksum field, without copying it.
    static constexpr uint8_t kZero[4] = {};
    const uint32_t crc = crc32cExtend(crc32cExtend(crc32c(p.first(8)), kZero), body);
    if (crc != v.header_.checksum) return std::nullopt;
  }
  v.chunks_ = ChunkRange(body, *count);
  return v;
}

std::optional<DataChunkView> DataChunkView::parse(const ChunkView& c) noexcept {
  if (c.value.size() < 12) return std::nullopt;
  const uint8_t* p = c.value.data();
  return DataChunkView{get32(p),
                       get16(p + 4),
                       get16(p + 6),
                       get32(p + 8),
                       (c.flags & kFlagUnordered) != 0,
                       (c.flags & kFlagBeginning) != 0,
                       (c.flags & kFlagEnding) != 0,
                       (c.flags & kFlagImmediate) != 0,
                       c.value.subspan(12)};
}

std::optional<IDataChunkView> IDataChunkView::parse(const ChunkView& c) noexcept {
  if (c.value.size() < 16) return std::nullopt;
  const uint8_t* p = c.value.data();
  return IDataChunkView{get32(p),
                        get16(p + 4),
                        get32(p + 8),
                        get32(p + 12),
                        (c.flags & kFlagUnordered) != 0,
                        (c.flags & kFlagBeginning) != 0,
                        (c.flags & kFlagEnding) != 0,
                        (c.flags & kFlagImmediate) != 0,
                        c.value.subspan(16)};
}

std::optional<InitChunkView> InitChunkView::parse(const ChunkView& c) noexcept {
  if (c.value.size() < 16) return std::nullopt;
  const uint8_t* p = c.value.data();
  const auto params = c.value.subspan(16);
  const auto count = countTlvs(params);
  if (!count) return std::nullopt;
  return InitChunkView{get32(p), get32(p + 4), get16(p + 8), get16(p + 10), get32(p + 12), ParamRange(params, *count)};
}

std::optional<SackChunkView> SackChunkView::parse(const ChunkView& c) noexcept {
  if (c.value.size() < 12) return std::nullopt;
  const uint8_t* p = c.value.data();
  const size_t gaps = get16(p + 8), dups = get16(p + 10);
  if (c.value.size() < 12 + gaps * 4 + dups * 4) return std::nullopt;
  return SackChunkView{get32(p), get32(p + 4), GapRange(c.value.subspan(12, gaps * 4)),
                       TsnRange(c.value.subspan(12 + gaps * 4, dups * 4))};
}

PacketBuilder::PacketBuilder(uint16_t srcPort, uint16_t dstPort, uint32_t vtag, size_t capacity,
                             std::pmr::memory_resource* memory)
    : buf_(memory), capacity_(capacity) {
  buf_.reserve(std::min<size_t>(capacity, 1500));
  put16(srcPort);
  put16(dstPort);
  put32(vtag);
  put32(0);  // checksum, written by finish()
}

void PacketBuilder::put16(uint16_t v) {
  const uint8_t b[] = {static_cast<uint8_t>(v >> 8), static_cast<uint8_t>(v)};
  buf_.insert(buf_.end(), b, b + 2);
}
void PacketBuilder::put32(uint32_t v) {
  const uint8_t b[] = {static_cast<uint8_t>(v >> 24), static_cast<uint8_t>(v >> 16), static_cast<uint8_t>(v >> 8),
                       static_cast<uint8_t>(v)};
  buf_.insert(buf_.end(), b, b + 4);
}

size_t PacketBuilder::room() const noexcept {
  const size_t used = padded(buf_.size()) + 4;
  return capacity_ > used ? capacity_ - used : 0;
}

bool PacketBuilder::begin(ChunkType type, uint8_t flags, size_t valueLen) {
  if (valueLen > 65535 - 4 || padded(buf_.size()) + 4 + valueLen > capacity_) return false;
  buf_.resize(padded(buf_.size()), 0);  // pad the previous chunk
  chunkStart_ = buf_.size();
  put8(static_cast<uint8_t>(type));
  put8(flags);
  put16(static_cast<uint16_t>(4 + valueLen));
  return true;
}

void PacketBuilder::end() {}

bool PacketBuilder::addRaw(ChunkType type, uint8_t flags, std::span<const uint8_t> value) {
  if (!begin(type, flags, value.size())) return false;
  putBytes(value);
  return true;
}

namespace {
uint8_t dataFlags(bool unordered, bool beginning, bool ending, bool immediate) {
  return static_cast<uint8_t>((unordered ? kFlagUnordered : 0) | (beginning ? kFlagBeginning : 0) |
                              (ending ? kFlagEnding : 0) | (immediate ? kFlagImmediate : 0));
}
}  // namespace

bool PacketBuilder::add(const DataChunk& c) {
  if (!begin(ChunkType::Data, dataFlags(c.unordered, c.beginning, c.ending, c.immediate), 12 + c.payload.size()))
    return false;
  put32(c.tsn);
  put16(c.stream);
  put16(c.ssn);
  put32(c.ppid);
  putBytes(c.payload);
  return true;
}

bool PacketBuilder::add(const IDataChunk& c) {
  if (!begin(ChunkType::IData, dataFlags(c.unordered, c.beginning, c.ending, c.immediate), 16 + c.payload.size()))
    return false;
  put32(c.tsn);
  put16(c.stream);
  put16(0);
  put32(c.mid);
  put32(c.ppidOrFsn);
  putBytes(c.payload);
  return true;
}

bool PacketBuilder::add(const InitChunk& c) {
  // Every parameter is padded except the last, whose padding is the chunk's (§3.2.1).
  size_t paramsLen = 0;
  for (size_t i = 0; i < c.params.size(); ++i)
    paramsLen += i + 1 < c.params.size() ? padded(4 + c.params[i].value.size()) : 4 + c.params[i].value.size();
  if (!begin(c.ack ? ChunkType::InitAck : ChunkType::Init, 0, 16 + paramsLen)) return false;
  put32(c.initiateTag);
  put32(c.aRwnd);
  put16(c.outStreams);
  put16(c.inStreams);
  put32(c.initialTsn);
  for (size_t i = 0; i < c.params.size(); ++i) {
    put16(c.params[i].type);
    put16(static_cast<uint16_t>(4 + c.params[i].value.size()));
    putBytes(c.params[i].value);
    if (i + 1 < c.params.size()) buf_.resize(padded(buf_.size()), 0);
  }
  return true;
}

bool PacketBuilder::add(const SackChunk& c) {
  if (!begin(ChunkType::Sack, 0, 12 + 4 * c.gaps.size() + 4 * c.duplicates.size())) return false;
  put32(c.cumTsnAck);
  put32(c.aRwnd);
  put16(static_cast<uint16_t>(c.gaps.size()));
  put16(static_cast<uint16_t>(c.duplicates.size()));
  for (const GapBlock& g : c.gaps) {
    put16(g.start);
    put16(g.end);
  }
  for (uint32_t d : c.duplicates) put32(d);
  return true;
}

Bytes PacketBuilder::finish() {
  const auto p = seal();
  return Bytes(p.begin(), p.end());
}

std::span<const uint8_t> PacketBuilder::seal() {
  buf_.resize(padded(buf_.size()), 0);
  buf_[8] = buf_[9] = buf_[10] = buf_[11] = 0;
  const uint32_t crc = crc32c(buf_);
  buf_[8] = static_cast<uint8_t>(crc);
  buf_[9] = static_cast<uint8_t>(crc >> 8);
  buf_[10] = static_cast<uint8_t>(crc >> 16);
  buf_[11] = static_cast<uint8_t>(crc >> 24);
  return buf_;
}

}  // namespace wa::sctp
