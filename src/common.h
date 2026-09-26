#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace wa {
using Bytes = std::vector<uint8_t>;

[[nodiscard]] std::string base64Encode(const Bytes& data);
[[nodiscard]] Bytes base64Decode(const std::string& s);
[[nodiscard]] std::string base64UrlEncode(const Bytes& data);  // for the ?ED= routing param
[[nodiscard]] std::string toHex(const Bytes& data);
[[nodiscard]] Bytes fromHex(const std::string& hex);

// Integers from text without exceptions (std::from_chars), read like
// std::stoll and JavaScript's parseInt: leading whitespace and a sign are
// skipped, reading stops at the first non-digit ("12px" -> 12). nullopt
// when there is no digit or the value does not fit. parseUint rejects '-'.
[[nodiscard]] std::optional<int64_t> parseInt(std::string_view text, int base = 10) noexcept;
[[nodiscard]] std::optional<uint64_t> parseUint(std::string_view text, int base = 10) noexcept;

// Names the calling thread for debuggers, top -H and profilers (at most 15
// characters are kept on Linux). No-op where unsupported.
void setThreadName(const char* name) noexcept;

// Runs `f` when the scope ends (cleanup that must also happen on exceptions).
template <class F>
class ScopeExit {
 public:
  explicit ScopeExit(F f) : f_(std::move(f)) {}
  ~ScopeExit() { f_(); }
  ScopeExit(const ScopeExit&) = delete;
  ScopeExit& operator=(const ScopeExit&) = delete;

 private:
  F f_;
};
}  // namespace wa
