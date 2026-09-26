#pragma once
#include <optional>
#include <stdexcept>
#include <string>

// The Boom errors Baileys throws: a message plus an HTTP-like status code
// (DisconnectReason values for connection errors, the server's error code for
// failed IQs).
namespace wa {

struct WaError : std::runtime_error {
  WaError(const std::string& message, int code = 500, std::string extra = {})
      : std::runtime_error(message), statusCode(code), data(std::move(extra)) {}
  int statusCode;
  std::string data;  // optional context (e.g. the error node as text)
};

}  // namespace wa
