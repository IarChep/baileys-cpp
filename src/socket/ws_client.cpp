#include "socket/ws_client.h"

#include "utils/http.h"

#include <ixwebsocket/IXWebSocket.h>

#include <filesystem>
#include <stdexcept>

namespace wa::socket {

std::string resolveTlsCaFile(const std::string& configured) { return utils::resolveTlsCaFile(configured); }

WsClient::WsClient(std::string url, std::string caFile)
    : ws_(std::make_unique<ix::WebSocket>()) {
  if (!caFile.empty()) {
    ix::SocketTLSOptions tls;
    tls.caFile = std::move(caFile);
    ws_->setTLSOptions(tls);
  }
  ws_->setUrl(std::move(url));
  ws_->disableAutomaticReconnection();  // Baileys handles reconnect itself

  ws_->setOnMessageCallback([this](const ix::WebSocketMessagePtr& msg) {
    switch (msg->type) {
      case ix::WebSocketMessageType::Open:
        if (onOpen) onOpen();
        break;
      case ix::WebSocketMessageType::Message:
        // Binary (and text) frames both land in msg->str as raw bytes.
        if (onBytes) onBytes(Bytes(msg->str.begin(), msg->str.end()));
        break;
      case ix::WebSocketMessageType::Close:
        if (onClose) onClose(msg->closeInfo.code, msg->closeInfo.reason);
        break;
      case ix::WebSocketMessageType::Error:
        // Treat errors like a close so Task 11 can react uniformly.
        // 1006 = RFC 6455 "abnormal closure" — no wire close frame received.
        if (onClose) onClose(1006, msg->errorInfo.reason);
        break;
      default:
        break;
    }
  });
}

WsClient::~WsClient() = default;

void WsClient::connect() { ws_->start(); }

void WsClient::send(const Bytes& data) {
  ws_->sendBinary(std::string(data.begin(), data.end()));
}

bool WsClient::isOpen() const {
  return ws_->getReadyState() == ix::ReadyState::Open;
}

void WsClient::close() { ws_->stop(); }

}  // namespace wa::socket
