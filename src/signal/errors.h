#pragma once
#include <stdexcept>
#include <string>

#include "common.h"

// libsignal-node src/errors.js
namespace wa::signal {

struct SignalError : std::runtime_error {
  using std::runtime_error::runtime_error;
};

struct UntrustedIdentityKeyError : SignalError {
  UntrustedIdentityKeyError(std::string addr, Bytes identityKey)
      : SignalError("UntrustedIdentityKeyError: " + addr),
        addr(std::move(addr)),
        identityKey(std::move(identityKey)) {}
  std::string addr;
  Bytes identityKey;
};

struct SessionError : SignalError {
  using SignalError::SignalError;
};

struct MessageCounterError : SessionError {
  using SessionError::SessionError;
};

struct PreKeyError : SessionError {
  using SessionError::SessionError;
};

}  // namespace wa::signal
