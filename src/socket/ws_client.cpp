#include "socket/ws_client.h"

#include <ixwebsocket/IXWebSocket.h>

#include <filesystem>
#include <stdexcept>

namespace wa::socket {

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
  throw std::runtime_error(
      "no TLS CA bundle found: set Config::tlsCaFile to a PEM file or PEM text");
}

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
