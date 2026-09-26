// Sends the same traffic as Baileys (a WebSocket session with three binary
// frames, a media download GET and an upload POST) through our net stack or
// through IXWebSocket, to compare what goes on the wire:
//   wire_client ours|ix PORT
#include <ixwebsocket/IXHttpClient.h>
#include <ixwebsocket/IXWebSocket.h>

#include <atomic>
#include <chrono>
#include <iostream>
#include <thread>

#include "socket/ws_client.h"
#include "utils/http.h"
#include "utils/media.h"

using namespace wa;

int main(int argc, char** argv) {
  if (argc < 3) return 2;
  const std::string mode = argv[1], port = argv[2];
  const std::string base = "127.0.0.1:" + port;
  const Bytes f1{1, 2, 3, 4, 5}, f2(200, 7), f3(70000, 9);
  std::atomic<bool> done{false};

  if (mode == "ours") {
    socket::WsOptions o;
    o.origin = utils::kDefaultOrigin;  // what WASocket passes
    socket::WsClient ws("ws://" + base + "/ws/chat", o);
    ws.onOpen = [&] {
      ws.send(f1);
      ws.send(f2);
      ws.send(f3);
    };
    ws.onClose = [&](uint16_t, std::string) { done = true; };
    ws.connect();
    while (!done) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    ws.close();

    utils::HttpOptions dl;  // downloadContentFromMessage
    dl.headers["Origin"] = utils::kDefaultOrigin;
    dl.headers["Range"] = "bytes=0-";
    (void)utils::httpRequest("GET", "http://" + base + "/v/t62.7118-24/abc?ccb=1", "", dl);
    utils::HttpOptions up;  // waUploadToServer
    up.headers["Content-Type"] = "application/octet-stream";
    up.headers["Origin"] = utils::kDefaultOrigin;
    (void)utils::httpRequest("POST", "http://" + base + "/mms/image/TOKEN?auth=A&token=TOKEN", std::string(1000, '\1'),
                             up);
  } else {
    ix::WebSocket ws;  // configured like the former IX-based WsClient
    ws.setUrl("ws://" + base + "/ws/chat");
    ws.disableAutomaticReconnection();
    ws.setOnMessageCallback([&](const ix::WebSocketMessagePtr& m) {
      if (m->type == ix::WebSocketMessageType::Open) {
        ws.sendBinary(std::string(f1.begin(), f1.end()));
        ws.sendBinary(std::string(f2.begin(), f2.end()));
        ws.sendBinary(std::string(f3.begin(), f3.end()));
      } else if (m->type == ix::WebSocketMessageType::Close || m->type == ix::WebSocketMessageType::Error) {
        done = true;
      }
    });
    ws.start();
    while (!done) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    ws.stop();

    ix::HttpClient client;  // like the former utils/http.cpp
    auto a = client.createRequest();
    a->extraHeaders["Origin"] = utils::kDefaultOrigin;
    a->extraHeaders["Range"] = "bytes=0-";
    a->compress = false;
    client.request("http://" + base + "/v/t62.7118-24/abc?ccb=1", "GET", "", a);
    auto b = client.createRequest();
    b->extraHeaders["Content-Type"] = "application/octet-stream";
    b->extraHeaders["Origin"] = utils::kDefaultOrigin;
    b->compress = false;
    client.request("http://" + base + "/mms/image/TOKEN?auth=A&token=TOKEN", "POST", std::string(1000, '\1'), b);
  }
  return 0;
}
