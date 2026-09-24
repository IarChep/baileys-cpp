#pragma once
#include <array>
#include <optional>
#include <string>

namespace wa::socket {

// Port of Baileys fetchLatestWaWebVersion (Utils/generics.ts): read the current
// client_revision from https://web.whatsapp.com/sw.js -> {2, 3000, revision}.
// Returns nullopt on any network/parse failure (caller keeps its default).
// caFile: see resolveTlsCaFile() (ws_client.h).
std::optional<std::array<int, 3>> fetchLatestWaWebVersion(const std::string& caFile,
                                                          int timeoutSecs = 10);

// Pure parser for the sw.js body (exposed for tests).
std::optional<std::array<int, 3>> parseWaWebVersion(const std::string& swJs);

}  // namespace wa::socket
