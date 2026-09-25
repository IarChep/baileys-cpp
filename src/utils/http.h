#pragma once
#include <functional>
#include <map>
#include <string>

// Small HTTP(S) client over IXWebSocket's HttpClient (TLS via mbedTLS), used
// for media upload/download and link fetches.
namespace wa::utils {

// A PEM bundle path: `configured` if set, else the first system bundle found.
// Throws when there is none (mbedTLS has no built-in trust store).
std::string resolveTlsCaFile(const std::string& configured);

struct HttpOptions {
  std::map<std::string, std::string> headers;
  std::string tlsCaFile;  // resolved with resolveTlsCaFile for https URLs
  int timeoutSecs = 60;
  bool followRedirects = true;
};

struct HttpResult {
  int status = 0;  // 0 when the request failed before a response
  std::string body;  // empty when a chunk callback consumed it
  std::map<std::string, std::string> headers;
  std::string error;
};

// `onChunk` streams the response body instead of collecting it.
HttpResult httpRequest(const std::string& method, const std::string& url, const std::string& body,
                       const HttpOptions& opts = {},
                       const std::function<void(const std::string& chunk)>& onChunk = {});

}  // namespace wa::utils
