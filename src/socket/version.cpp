#include "socket/version.h"

#include "utils/http.h"

#include <regex>

namespace wa::socket {

std::optional<std::array<int, 3>> parseWaWebVersion(const std::string& swJs) {
  // generics.ts: /\\?"client_revision\\?":\s*(\d+)/
  static const std::regex re(R"(\\?"client_revision\\?":\s*(\d+))");
  std::smatch m;
  if (!std::regex_search(swJs, m, re)) return std::nullopt;
  try {
    return std::array<int, 3>{2, 3000, std::stoi(m[1].str())};
  } catch (...) {
    return std::nullopt;
  }
}

std::optional<std::array<int, 3>> fetchLatestWaWebVersion(const std::string& caFile, int timeoutSecs,
                                                          const std::string& proxy) {
  utils::HttpOptions http;
  http.tlsCaFile = caFile;
  http.proxy = proxy;
  http.timeoutSecs = timeoutSecs;
  http.decompress = true;
  // generics.ts: minimal headers that get past WA's anti-bot check.
  http.headers["sec-fetch-site"] = "none";
  http.headers["User-Agent"] =
      "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/131.0.0.0 Safari/537.36";
  const utils::HttpResult res = utils::httpRequest("GET", "https://web.whatsapp.com/sw.js", "", http);
  if (res.status != 200) return std::nullopt;
  return parseWaWebVersion(res.body);
}

std::optional<std::array<int, 3>> parseBaileysDefaultsVersion(const std::string& defaultsTs) {
  static const std::regex re(R"(const version = \[(\d+),\s*(\d+),\s*(\d+)\])");
  std::smatch m;
  if (!std::regex_search(defaultsTs, m, re)) return std::nullopt;
  try {
    return std::array<int, 3>{std::stoi(m[1]), std::stoi(m[2]), std::stoi(m[3])};
  } catch (...) {
    return std::nullopt;
  }
}

std::optional<std::array<int, 3>> fetchLatestBaileysVersion(const std::string& caFile, int timeoutSecs,
                                                           const std::string& proxy) {
  utils::HttpOptions http;
  http.tlsCaFile = caFile;
  http.proxy = proxy;
  http.timeoutSecs = timeoutSecs;
  http.decompress = true;
  const utils::HttpResult res = utils::httpRequest(
      "GET", "https://raw.githubusercontent.com/WhiskeySockets/Baileys/master/src/Defaults/index.ts", "", http);
  if (res.status != 200) return std::nullopt;
  return parseBaileysDefaultsVersion(res.body);
}

}  // namespace wa::socket
