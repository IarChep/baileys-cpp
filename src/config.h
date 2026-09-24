#pragma once
#include <array>
#include <optional>
#include <string>

#include "common.h"

namespace wa::auth {

// Bundled WA Web version (Baileys/src/Defaults/baileys-version.json). WhatsApp
// rejects stale clients (`<failure reason="405">`), so main() refreshes it at
// startup from web.whatsapp.com/sw.js via fetchLatestWaWebVersion().
constexpr std::array<int, 3> kDefaultWaVersion{2, 3000, 1043857760};

// Ported from Baileys SocketConfig (the subset M1 reads).
struct Config {
  std::array<int, 3> version = kDefaultWaVersion;
  std::array<std::string, 2> browser{"Ubuntu", "Chrome"};  // [os, browser]
  bool syncFullHistory = false;
  std::string countryCode = "US";

  std::string waWebSocketUrl = "wss://web.whatsapp.com/ws/chat";
  // TLS trust anchors: PEM file path or PEM text; empty = probe the usual Linux
  // bundle paths; "NONE" = skip TLS verification (the Noise layer still pins
  // WhatsApp's certificate chain). Mobile apps should pass their own bundle.
  std::string tlsCaFile;
  int connectTimeoutMs = 20'000;     // Noise handshake must finish within this
  int keepAliveIntervalMs = 30'000;  // ping cadence + dead-connection detection
  int defaultQueryTimeoutMs = 60'000;  // query() timeout
  int qrTimeoutMs = 0;               // 0 = Baileys default: 60s first QR, 20s after

  // Pinned root key of the Noise certificate chain. Unset = WA_CERT_DETAILS.PUBLIC_KEY.
  // Only the offline fake-server test overrides this.
  std::optional<Bytes> noiseCertRootKey;
};

}  // namespace wa::auth
