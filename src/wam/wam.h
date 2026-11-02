#pragma once
#include <cstdint>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include "wa_error.h"
#include "common.h"

// Port of Baileys/src/WAM: WhatsApp's analytics ("WAM") binary encoding, sent
// with WASocket::sendWAMBuffer.
namespace wa::wam {

// null | integer | float | string (booleans are sent as 0/1)
using Value = std::variant<std::monostate, int64_t, double, bool, std::string>;

// One event: its field values and the global attributes sent before it, in
// order (the JS objects' key order).
struct EventInput {
  std::string name;
  std::vector<std::pair<std::string, Value>> props;
  std::vector<std::pair<std::string, Value>> globals;
};

struct BinaryInfo {
  int protocolVersion = 5;
  int sequence = 0;
  std::vector<EventInput> events;
};

// Throws std::invalid_argument for an unknown event/global name or a null
// event field (Baileys throws 'missing').
[[nodiscard]] Result<Bytes> encodeWAM(const BinaryInfo& info);  // an unknown event, field or global: 400

// ---- WAM/constants.ts (generated: constants.cpp) ----
struct EventDef {
  const char* name;
  int id;
  int weight;
  std::vector<std::pair<const char*, int>> props;  // field name -> id
};
struct GlobalDef {
  const char* name;
  int id;
};
[[nodiscard]] const std::vector<EventDef>& webEvents();
[[nodiscard]] const std::vector<GlobalDef>& webGlobals();

}  // namespace wa::wam
