#include "utils/http.h"

#include <ixwebsocket/IXHttpClient.h>

#include <filesystem>
#include <stdexcept>

namespace wa::utils {

std::string resolveTlsCaFile(const std::string& configured) {
  if (!configured.empty()) return configured;
  static const char* kBundles[] = {
      "/etc/ssl/certs/ca-certificates.crt",                 // Debian/Ubuntu/Alpine/Arch
      "/etc/pki/tls/certs/ca-bundle.crt",                   // Fedora/RHEL
      "/etc/ssl/ca-bundle.pem",                             // openSUSE
      "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",  // CentOS/RHEL 7+
      "/etc/ssl/cert.pem",                                  // macOS/BSD/Alpine
  };
  for (const char* path : kBundles) {
    if (std::filesystem::exists(path)) return path;
  }
  throw std::runtime_error("no TLS CA bundle found: set Config::tlsCaFile to a PEM file or PEM text");
}

HttpResult httpRequest(const std::string& method, const std::string& url, const std::string& body,
                       const HttpOptions& opts, const std::function<void(const std::string&)>& onChunk) {
  ix::HttpClient client;
  if (url.rfind("https://", 0) == 0) {
    ix::SocketTLSOptions tls;
    tls.caFile = resolveTlsCaFile(opts.tlsCaFile);
    client.setTLSOptions(tls);
  }
  ix::HttpRequestArgsPtr args = client.createRequest(url, method);
  for (const auto& [k, v] : opts.headers) args->extraHeaders[k] = v;
  args->connectTimeout = opts.timeoutSecs;
  args->transferTimeout = opts.timeoutSecs;
  args->followRedirects = opts.followRedirects;
  args->compress = false;  // media is already compressed; keeps byte ranges exact
  if (onChunk) args->onChunkCallback = onChunk;
  args->body = body;
  // IXWebSocket only sends a body for POST/PUT/PATCH and needs an explicit type
  if (!body.empty() && !opts.headers.count("Content-Type"))
    args->extraHeaders["Content-Type"] = "application/octet-stream";

  ix::HttpResponsePtr res = client.request(url, method, body, args);
  HttpResult out;
  if (!res) {
    out.error = "no response";
    return out;
  }
  out.status = res->statusCode;
  out.body = std::move(res->body);
  for (const auto& [k, v] : res->headers) out.headers[k] = v;
  if (res->errorCode != ix::HttpErrorCode::Ok) out.error = res->errorMsg.empty() ? "http error" : res->errorMsg;
  return out;
}

}  // namespace wa::utils
