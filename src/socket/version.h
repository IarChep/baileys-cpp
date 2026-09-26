#pragma once
#include <array>
#include <optional>
#include <string>

namespace wa::socket {

// Port of Baileys fetchLatestWaWebVersion (Utils/generics.ts): read the current
// client_revision from https://web.whatsapp.com/sw.js -> {2, 3000, revision}.
// Returns nullopt on any network/parse failure (caller keeps its default).
// caFile: see resolveTlsCaFile() (ws_client.h); proxy: as Config::fetchAgent.
[[nodiscard]] std::optional<std::array<int, 3>> fetchLatestWaWebVersion(const std::string& caFile, int timeoutSecs = 10,
                                                                        const std::string& proxy = "");

// generics.ts fetchLatestBaileysVersion: the WA Web version Baileys' master
// branch bundles (Defaults/index.ts, `const version = [a, b, c]`).
[[nodiscard]] std::optional<std::array<int, 3>> fetchLatestBaileysVersion(const std::string& caFile,
                                                                          int timeoutSecs = 10,
                                                                          const std::string& proxy = "");
[[nodiscard]] std::optional<std::array<int, 3>> parseBaileysDefaultsVersion(const std::string& defaultsTs);

// generics.ts isWABusinessPlatform: creds.platform of a WhatsApp Business app.
[[nodiscard]] inline bool isWABusinessPlatform(const std::string& platform) {
  return platform == "smbi" || platform == "smba";
}

// Pure parser for the sw.js body (exposed for tests).
[[nodiscard]] std::optional<std::array<int, 3>> parseWaWebVersion(const std::string& swJs);

}  // namespace wa::socket
