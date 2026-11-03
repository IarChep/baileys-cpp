#pragma once
#include <string>

#include "wa_error.h"

// libsignal-node src/errors.js. The error classes become tags in WaError::data:
// SignalError "signal" (400), SessionError "signal.session", MessageCounterError
// "signal.message_counter", PreKeyError "signal.prekey" and
// UntrustedIdentityKeyError "signal.untrusted_identity" (401).
namespace wa::signal {

[[nodiscard]] inline std::unexpected<WaError> signalError(const std::string& message) {
  return fail(message, 400, "signal");
}
[[nodiscard]] inline std::unexpected<WaError> sessionError(const std::string& message) {
  return fail(message, 401, "signal.session");
}
[[nodiscard]] inline std::unexpected<WaError> messageCounterError(const std::string& message) {
  return fail(message, 401, "signal.message_counter");
}
[[nodiscard]] inline std::unexpected<WaError> preKeyError(const std::string& message) {
  return fail(message, 401, "signal.prekey");
}
[[nodiscard]] inline std::unexpected<WaError> untrustedIdentityError(const std::string& address) {
  return fail("UntrustedIdentityKeyError: " + address, 401, "signal.untrusted_identity");
}

}  // namespace wa::signal
