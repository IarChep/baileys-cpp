#include "socket/version.h"

#include "common.h"
#include "utils/http.h"

#include <regex>

namespace wa::socket {

std::optional<std::array<int, 3>> parseWaWebVersion(const std::string& swJs) {
  // generics.ts: /\\?"client_revision\\?":\s*(\d+)/
  static const std::regex re(R"(\\?"client_revision\\?":\s*(\d+))");
  std::smatch m;
  if (!std::regex_search(swJs, m, re)) return std::nullopt;
  const auto revision = parseInt(m[1].str());
  if (!revision || *revision > INT32_MAX) return std::nullopt;
  return std::array<int, 3>{2, 3000, static_cast<int>(*revision)};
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
  std::array<int, 3> v{};
  for (int i = 0; i < 3; ++i) {
    const auto part = parseInt(m[i + 1].str());
    if (!part || *part > INT32_MAX) return std::nullopt;
    v[i] = static_cast<int>(*part);
  }
  return v;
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
