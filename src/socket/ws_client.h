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
class WsClient {
 public:
  explicit WsClient(std::string url);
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
