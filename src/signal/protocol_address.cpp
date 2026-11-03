#include "signal/protocol_address.h"

#include <cctype>
#include <stdexcept>

#include "common.h"

namespace wa::signal {

ProtocolAddress::ProtocolAddress(std::string id_, uint32_t deviceId_) : id(std::move(id_)), deviceId(deviceId_) {
  if (id.find('.') != std::string::npos) throw std::invalid_argument("encoded addr detected");
}

Result<ProtocolAddress> ProtocolAddress::from(const std::string& encoded) {
  // JS: /.*\.\d+/ then split('.') -> parts[0], parseInt(parts[1])
  auto dot = encoded.find('.');
  if (dot == std::string::npos || dot + 1 >= encoded.size() ||
      !std::isdigit(static_cast<unsigned char>(encoded[dot + 1])))
    return fail("Invalid address encoding", 400, "signal");
  size_t end = encoded.find('.', dot + 1);
  return ProtocolAddress(encoded.substr(0, dot),
                         static_cast<uint32_t>(parseUint(encoded.substr(dot + 1, end - dot - 1)).value_or(0)));
}

}  // namespace wa::signal
