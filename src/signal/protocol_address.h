#pragma once
#include <cstdint>
#include <string>

// libsignal-node src/protocol_address.js: "<id>.<deviceId>"
namespace wa::signal {

struct ProtocolAddress {
  ProtocolAddress(std::string id, uint32_t deviceId);
  static ProtocolAddress from(const std::string& encoded);

  std::string toString() const { return id + "." + std::to_string(deviceId); }
  bool operator==(const ProtocolAddress&) const = default;

  std::string id;
  uint32_t deviceId;
};

}  // namespace wa::signal
