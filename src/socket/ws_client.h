#pragma once
#include <functional>
#include <memory>
#include <string>

#include "common.h"

namespace ix {
class WebSocket;
}

namespace wa::socket {

// Thin binary-WebSocket client over IXWebSocket. Task 11 owns one of these,
// connects to wss://web.whatsapp.com/ws/chat, and pumps bytes through Noise.
// Reconnection is disabled — Baileys handles reconnect itself.
//
// THREADING: onOpen/onBytes/onClose are invoked on IXWebSocket's internal
// thread, not the caller's. Consumers must synchronize before touching any
// shared state (e.g. the Noise handler / socket state) from these callbacks.
// CA bundle for TLS peer verification. IXWebSocket's mbedTLS backend cannot
// read the OS trust store on Linux/Android, so it needs a PEM file (or PEM text).
// `configured` wins when non-empty ("NONE" disables verification); otherwise
// the usual Linux/BSD bundle paths are probed. Throws if nothing is found.
std::string resolveTlsCaFile(const std::string& configured);

class WsClient {
 public:
  // caFile: result of resolveTlsCaFile(); ignored for ws:// URLs.
  explicit WsClient(std::string url, std::string caFile = "");
  ~WsClient();

  void connect();
  void send(const Bytes& data);  // BINARY frame
  bool isOpen() const;
  void close();

  std::function<void()> onOpen;
  std::function<void(Bytes)> onBytes;
  std::function<void(uint16_t code, std::string reason)> onClose;

 private:
  std::unique_ptr<ix::WebSocket> ws_;
};

}  // namespace wa::socket
