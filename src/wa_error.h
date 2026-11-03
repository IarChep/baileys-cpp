#pragma once
#include <expected>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <utility>

// Baileys' Boom errors: a message plus an HTTP-like status code (DisconnectReason
// values for connection errors, the server's error code for failed IQs).
//
// Errors a caller can expect (the network, the server, untrusted data, bad input,
// files) travel as values: Result<T>. Exceptions are left to the exceptional: a
// broken invariant, std::bad_alloc, a precondition a correct program never violates.
namespace wa {

struct WaError : std::runtime_error {
  WaError(const std::string& message, int code = 500, std::string extra = {})
      : std::runtime_error(message), statusCode(code), data(std::move(extra)) {}
  int statusCode;
  std::string data;  // optional context (the error node as text, or a kind tag such as "net")
};

// Result<void> is the one Result a caller may drop: an action that only reports
// success or failure can be fired and forgotten. libstdc++ marks std::expected
// itself [[nodiscard]], so the void case is a plain subclass without the mark;
// Results carrying a value stay [[nodiscard]].
class VoidResult : public std::expected<void, WaError> {
 public:
  using std::expected<void, WaError>::expected;
  VoidResult() = default;
  VoidResult(std::expected<void, WaError> r) : std::expected<void, WaError>(std::move(r)) {}
};

template <class T>
struct ResultOf {
  using type = std::expected<T, WaError>;
};
template <>
struct ResultOf<void> {
  using type = VoidResult;
};
template <class T>
using Result = typename ResultOf<T>::type;

// return wa::fail("why", 404);
[[nodiscard]] inline std::unexpected<WaError> fail(const std::string& message, int code = 500, std::string data = {}) {
  return std::unexpected(WaError(message, code, std::move(data)));
}

// ponytail: transitional bridge for callers not converted yet (API unification plan, Part B);
// deleted with the last of them.
template <class T>
T orThrow(std::expected<T, WaError> r) {
  if (!r) throw std::move(r).error();
  if constexpr (!std::is_void_v<T>) return *std::move(r);
}
inline void orThrow(VoidResult r) {
  if (!r) throw std::move(r).error();
}

}  // namespace wa

// WA_TRY(var, expr): `auto var` = the value of the Result `expr`, or return its error
// from the enclosing function (which returns a Result). WA_TRY_VOID(expr) for Result<void>.
#define WA_TRY_CAT_(a, b) a##b
#define WA_TRY_CAT(a, b) WA_TRY_CAT_(a, b)
#define WA_TRY(var, expr)                                                                       \
  auto WA_TRY_CAT(var, _try_) = (expr);                                                         \
  if (!WA_TRY_CAT(var, _try_)) return std::unexpected(std::move(WA_TRY_CAT(var, _try_)).error()); \
  auto var = *std::move(WA_TRY_CAT(var, _try_))
#define WA_TRY_VOID(expr) WA_TRY_VOID_(expr, WA_TRY_CAT(wa_try_r_, __LINE__))  // per line: nests
#define WA_TRY_VOID_(expr, r)                                                    \
  do {                                                                           \
    if (auto r = (expr); !r) return std::unexpected(std::move(r).error());       \
  } while (0)
