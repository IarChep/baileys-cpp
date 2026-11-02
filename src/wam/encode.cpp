// Port of Baileys/src/WAM/encode.ts.
#include <optional>
#include <cmath>
#include <cstring>

#include "wam/wam.h"

namespace wa::wam {

namespace {

constexpr int kFlagByte = 8, FLAG_GLOBAL = 0, FLAG_EVENT = 1, FLAG_FIELD = 2, FLAG_EXTENDED = 4;

void putLE(Bytes& b, uint64_t v, int n) {
  for (int i = 0; i < n; ++i) b.push_back(static_cast<uint8_t>(v >> (8 * i)));
}

void header(Bytes& b, int key, int flag) {
  if (key < 256) {
    b.push_back(static_cast<uint8_t>(flag));
    b.push_back(static_cast<uint8_t>(key));
  } else {
    b.push_back(static_cast<uint8_t>(flag | kFlagByte));
    putLE(b, static_cast<uint16_t>(key), 2);
  }
}

void putDouble(Bytes& b, int key, int flag, double v) {
  header(b, key, flag | (7 << 4));
  uint64_t bits;
  std::memcpy(&bits, &v, 8);
  putLE(b, bits, 8);
}

void serializeInteger(Bytes& b, int key, int64_t value, int flag) {
  if (value == 0 || value == 1) {
    header(b, key, flag | static_cast<int>((value + 1) << 4));
  } else if (-128 <= value && value < 128) {
    header(b, key, flag | (3 << 4));
    b.push_back(static_cast<uint8_t>(static_cast<int8_t>(value)));
  } else if (-32768 <= value && value < 32768) {
    header(b, key, flag | (4 << 4));
    putLE(b, static_cast<uint16_t>(static_cast<int16_t>(value)), 2);
  } else if (-2147483648LL <= value && value < 2147483648LL) {
    header(b, key, flag | (5 << 4));
    putLE(b, static_cast<uint32_t>(static_cast<int32_t>(value)), 4);
  } else {
    putDouble(b, key, flag, static_cast<double>(value));
  }
}

// serializeData; false: a missing value outside the globals (Baileys throws "missing")
bool serialize(Bytes& b, int key, const Value& value, int flag) {
  if (std::holds_alternative<std::monostate>(value)) {
    if (flag != FLAG_GLOBAL) return false;
    header(b, key, flag);
  } else if (auto* bl = std::get_if<bool>(&value)) {
    serializeInteger(b, key, *bl ? 1 : 0, flag);
  } else if (auto* i = std::get_if<int64_t>(&value)) {
    serializeInteger(b, key, *i, flag);
  } else if (auto* d = std::get_if<double>(&value)) {
    // Number.isInteger: integral doubles take the integer encodings
    if (std::isfinite(*d) && std::floor(*d) == *d && std::fabs(*d) < 9.2e18)
      serializeInteger(b, key, static_cast<int64_t>(*d), flag);
    else putDouble(b, key, flag, *d);
  } else {
    const std::string& s = std::get<std::string>(value);
    if (s.size() < 256) {
      header(b, key, flag | (8 << 4));
      b.push_back(static_cast<uint8_t>(s.size()));
    } else if (s.size() < 65536) {
      header(b, key, flag | (9 << 4));
      putLE(b, s.size(), 2);
    } else {
      header(b, key, flag | (10 << 4));
      putLE(b, s.size(), 4);
    }
    b.insert(b.end(), s.begin(), s.end());
  }
  return true;
}

const EventDef* findEvent(const std::string& name) {
  for (const auto& e : webEvents())
    if (name == e.name) return &e;
  return nullptr;
}

std::optional<int> findGlobal(const std::string& name) {
  for (const auto& g : webGlobals())
    if (name == g.name) return g.id;
  return std::nullopt;
}

}  // namespace

Result<Bytes> encodeWAM(const BinaryInfo& info) {
  Bytes b{'W',
          'A',
          'M',
          static_cast<uint8_t>(info.protocolVersion),
          1 /* random flag */,
          static_cast<uint8_t>((info.sequence >> 8) & 0xff),
          static_cast<uint8_t>(info.sequence & 0xff),
          0 /* regular channel */};
  for (const EventInput& ev : info.events) {
    for (const auto& [name, value] : ev.globals) {
      const auto global = findGlobal(name);
      if (!global) return fail("unknown WAM global: " + name, 400);
      (void)serialize(b, *global, value, FLAG_GLOBAL);  // globals may be missing
    }
    const EventDef* found = findEvent(ev.name);
    if (!found) return fail("unknown WAM event: " + ev.name, 400);
    const EventDef& def = *found;
    bool extended = false;
    for (const auto& p : ev.props) extended = extended || !std::holds_alternative<std::monostate>(p.second);
    (void)serialize(b, def.id, static_cast<int64_t>(-def.weight), extended ? FLAG_EVENT : FLAG_EVENT | FLAG_EXTENDED);
    for (size_t i = 0; i < ev.props.size(); ++i) {
      const auto& [key, value] = ev.props[i];
      int id = -1;
      for (const auto& [n, pid] : def.props)
        if (key == n) id = pid;
      if (id < 0) return fail("unknown field " + key + " of WAM event " + ev.name, 400);
      extended = i < ev.props.size() - 1;
      if (!serialize(b, id, value, extended ? FLAG_EVENT : FLAG_FIELD | FLAG_EXTENDED))
        return fail("missing value for " + key + " of WAM event " + ev.name, 400);
    }
  }
  return b;
}

}  // namespace wa::wam
