#pragma once
// The State Cookie (RFC 9260 §5.1.3): everything the INIT ACK sender needs to
// build the association when the COOKIE ECHO arrives, so no state is kept
// before that. Fixed layout + HMAC-SHA256 under a per-process random secret.
#include <chrono>
#include <cstdint>
#include <optional>
#include <span>

#include "common.h"

namespace wa::sctp {

struct CookieState {
  int64_t createdUs = 0;  // steady_clock time of the INIT ACK
  uint32_t lifetimeMs = 0;
  uint32_t localTag = 0, peerTag = 0;        // the new association's tags
  uint32_t localTieTag = 0, peerTieTag = 0;  // §5.2.2: the existing association's, or 0
  uint32_t localInitialTsn = 0, peerInitialTsn = 0, peerArwnd = 0;
  uint16_t outStreams = 0, inStreams = 0;
  uint8_t peerExtensions = 0;  // Extension bits the peer announced
};

[[nodiscard]] Bytes sealCookie(const CookieState& s);
// nullopt for a cookie of the wrong size or with a bad MAC.
[[nodiscard]] std::optional<CookieState> openCookie(std::span<const uint8_t> cookie) noexcept;

// CSPRNG bytes (mbedTLS CTR-DRBG, thread-safe) for tags and initial TSNs (§5.3.1).
void fillRandom(std::span<uint8_t> out) noexcept;
[[nodiscard]] uint32_t randomNonZero32() noexcept;

}  // namespace wa::sctp
