#pragma once
#include <functional>
#include <map>
#include <string>

// Small HTTP/1.1 client (TLS via mbedTLS, proxies via net::connect), used
// for media upload/download, link previews and version fetches. One
// connection per request (Connection: close).
namespace wa::utils {

// A PEM bundle path: `configured` if set, else the first system bundle found.
// Throws when there is none (mbedTLS has no built-in trust store).
std::string resolveTlsCaFile(const std::string& configured);

struct HttpOptions {
  std::map<std::string, std::string> headers;
  std::string tlsCaFile;  // resolved with resolveTlsCaFile for https URLs
  int timeoutSecs = 60;  // connect, and then each read/write (inactivity)
  bool followRedirects = true;  // up to 10; 303 (and 301/302 after POST) turn into GET
  // Baileys' `fetchAgent`: proxy URL (see net::ConnectOptions); empty = direct.
  std::string proxy;
  // Sends Accept-Encoding: gzip, deflate and inflates such responses.
  bool decompress = false;
};

struct HttpResult {
  int status = 0;  // 0 when the request failed before a response
  std::string body;  // empty when a chunk callback consumed it
  std::map<std::string, std::string> headers;
  std::string error;
};

// `onChunk` streams the body of a 2xx response instead of collecting it
// (other responses still land in `body`). Network errors are reported in
// `error` (status 0 when no response arrived), never thrown.
HttpResult httpRequest(const std::string& method, const std::string& url, const std::string& body,
                       const HttpOptions& opts = {},
                       const std::function<void(const std::string& chunk)>& onChunk = {});

}  // namespace wa::utils
