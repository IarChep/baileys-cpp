#pragma once
#include <cstdint>
#include <string>

#include "wa_error.h"

// libsignal-node src/protocol_address.js: "<id>.<deviceId>"
namespace wa::signal {

struct ProtocolAddress {
  ProtocolAddress(std::string id, uint32_t deviceId);  // id must not contain '.'
  [[nodiscard]] static Result<ProtocolAddress> from(const std::string& encoded);  // error 400 when malformed

  std::string toString() const { return id + "." + std::to_string(deviceId); }
  bool operator==(const ProtocolAddress&) const = default;

  std::string id;
  uint32_t deviceId;
};

}  // namespace wa::signal
