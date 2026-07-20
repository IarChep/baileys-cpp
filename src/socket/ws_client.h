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
