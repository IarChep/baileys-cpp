#pragma once
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>

#include "net/net.h"
#include "utils/cache_store.h"

// Small HTTP/1.1 client (TLS via mbedTLS, proxies via net::connect), used
// for media upload/download, link previews and version fetches. One
// connection per request (Connection: close) unless HttpOptions::keepAlive.
namespace wa::utils {

// A PEM bundle path: `configured` if set, else the first system bundle found.
// Throws when there is none (mbedTLS has no built-in trust store).
[[nodiscard]] std::string resolveTlsCaFile(const std::string& configured);

struct HttpOptions {
  std::map<std::string, std::string> headers;
  std::string tlsCaFile;        // resolved with resolveTlsCaFile for https URLs
  int timeoutSecs = 60;         // connect, and then each read/write (inactivity)
  bool followRedirects = true;  // up to 10; 303 (and 301/302 after POST) turn into GET
  // Baileys' `fetchAgent`: proxy URL (see net::ConnectOptions); empty = direct.
  std::string proxy;
  // Sends Accept-Encoding: gzip, deflate and inflates such responses.
  bool decompress = false;
  // Reuse connections (per scheme, host, port, proxy and CA bundle; a few idle
  // ones kept for a minute): no TCP + TLS handshake per request.
  bool keepAlive = false;
  // host -> the address that answered last time (net::AddressCache); unset = the process's.
  std::shared_ptr<CacheStore<std::string>> addressCache;
  net::IpFamily ipFamily = net::IpFamily::Any;  // IPv4/IPv6 only (net::IpFamily)
  // Upload progress: body bytes written so far, of the whole body (64 KiB steps).
  std::function<void(uint64_t sent, uint64_t total)> onSent;
};

// Header names compare case-insensitively (as HTTP says).
struct CaseInsensitiveLess {
  bool operator()(const std::string& a, const std::string& b) const {
    return std::lexicographical_compare(a.begin(), a.end(), b.begin(), b.end(), [](char x, char y) {
      return std::tolower(static_cast<unsigned char>(x)) < std::tolower(static_cast<unsigned char>(y));
    });
  }
};
using HttpHeaders = std::map<std::string, std::string, CaseInsensitiveLess>;

struct HttpResult {
  int status = 0;       // 0 when the request failed before a response
  std::string body;     // empty when a chunk callback consumed it
  HttpHeaders headers;  // repeated fields joined with ", "
  std::string error;
};

// `onChunk` streams the body of a 2xx response instead of collecting it
// (other responses still land in `body`). Network errors are reported in
// `error` (status 0 when no response arrived), never thrown.
[[nodiscard]] HttpResult httpRequest(const std::string& method, const std::string& url, const std::string& body,
                                     const HttpOptions& opts = {},
                                     const std::function<void(const std::string& chunk)>& onChunk = {});

}  // namespace wa::utils
