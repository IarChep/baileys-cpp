#include "socket/ws_client.h"

#include <fcntl.h>
#include <mbedtls/sha1.h>
#include <poll.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <stdexcept>
#include <utility>

#include "crypto/cipher.h"
#include "logger.h"
#include "net/net.h"

namespace wa::socket {

namespace {

constexpr uint8_t kOpContinuation = 0x0, kOpText = 0x1, kOpBinary = 0x2, kOpClose = 0x8, kOpPing = 0x9,
                  kOpPong = 0xA;
constexpr uint64_t kMaxMessage = 256ull << 20;
constexpr int kCloseWaitMs = 1500;  // how long close() waits for the server's close frame

std::string lower(std::string s) {
  for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

std::string trim(const std::string& s) {
  const size_t b = s.find_first_not_of(" \t");
  if (b == std::string::npos) return "";
  return s.substr(b, s.find_last_not_of(" \t") - b + 1);
}

// Client frames are always masked (RFC 6455 5.3).
std::string encodeFrame(uint8_t opcode, const uint8_t* data, size_t len) {
  std::string f;
  f.reserve(len + 14);
  f.push_back(static_cast<char>(0x80 | opcode));
  if (len < 126) {
    f.push_back(static_cast<char>(0x80 | len));
  } else if (len <= 0xffff) {
    f.push_back(static_cast<char>(0x80 | 126));
    f.push_back(static_cast<char>(len >> 8));
    f.push_back(static_cast<char>(len & 0xff));
  } else {
    f.push_back(static_cast<char>(0x80 | 127));
    for (int i = 7; i >= 0; --i) f.push_back(static_cast<char>((static_cast<uint64_t>(len) >> (8 * i)) & 0xff));
  }
  const Bytes mask = crypto::randomBytes(4);
  f.append(reinterpret_cast<const char*>(mask.data()), 4);
  const size_t off = f.size();
  f.append(reinterpret_cast<const char*>(data), len);
  for (size_t i = 0; i < len; ++i) f[off + i] = static_cast<char>(f[off + i] ^ mask[i % 4]);
  return f;
}

std::string closeFrame(uint16_t code, const std::string& reason = "") {
  std::string payload;
  payload.push_back(static_cast<char>(code >> 8));
  payload.push_back(static_cast<char>(code & 0xff));
  payload += reason.substr(0, 123);
  return encodeFrame(kOpClose, reinterpret_cast<const uint8_t*>(payload.data()), payload.size());
}

std::string acceptKey(const std::string& key) {
  const std::string in = key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
  unsigned char digest[20];
  mbedtls_sha1(reinterpret_cast<const unsigned char*>(in.data()), in.size(), digest);
  return base64Encode(Bytes(digest, digest + 20));
}

// Sends the upgrade request; returns the bytes after the response head (the
// first frames, if the server was quick).
Bytes upgrade(net::Stream& s, const net::Url& u, const WsOptions& opts, net::Deadline deadline) {
  const std::string key = base64Encode(crypto::randomBytes(16));
  std::string req = "GET " + u.target + " HTTP/1.1\r\nHost: " + net::hostHeader(u) +
                    "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + key +
                    "\r\nSec-WebSocket-Version: 13\r\n";
  if (!opts.origin.empty()) req += "Origin: " + opts.origin + "\r\n";
  for (const auto& [k, v] : opts.headers) req += k + ": " + v + "\r\n";
  req += "\r\n";
  net::writeAll(s, req, deadline);

  std::string head;
  uint8_t buf[4096];
  size_t end;
  for (;;) {
    const size_t n = net::readSome(s, buf, sizeof buf, deadline);
    if (n == 0) throw net::NetError("connection closed during the WebSocket handshake");
    head.append(reinterpret_cast<const char*>(buf), n);
    if ((end = head.find("\r\n\r\n")) != std::string::npos) break;
    if (head.size() > 64 * 1024) throw net::NetError("WebSocket handshake response too long");
  }
  Bytes rest(head.begin() + static_cast<long>(end) + 4, head.end());
  head.resize(end);

  const std::string statusLine = head.substr(0, head.find("\r\n"));
  const size_t sp = statusLine.find(' ');
  const int status = sp == std::string::npos ? 0 : std::atoi(statusLine.c_str() + sp + 1);
  if (status != 101) throw net::NetError("Unexpected server response: " + statusLine);
  std::map<std::string, std::string> headers;
  size_t pos = head.find("\r\n");
  while (pos != std::string::npos && pos + 2 < head.size()) {
    const size_t next = head.find("\r\n", pos + 2);
    const std::string line = head.substr(pos + 2, next == std::string::npos ? std::string::npos : next - pos - 2);
    if (const size_t colon = line.find(':'); colon != std::string::npos)
      headers[lower(trim(line.substr(0, colon)))] = trim(line.substr(colon + 1));
    pos = next;
  }
  if (lower(headers["upgrade"]) != "websocket") throw net::NetError("WebSocket handshake: bad Upgrade header");
  if (headers["sec-websocket-accept"] != acceptKey(key))
    throw net::NetError("WebSocket handshake: bad Sec-WebSocket-Accept");
  return rest;
}

}  // namespace

std::string resolveTlsCaFile(const std::string& configured) { return net::resolveTlsCaFile(configured); }

WsClient::WsClient(std::string url, WsOptions opts) : url_(std::move(url)), opts_(std::move(opts)) {
  int p[2];
  if (::pipe(p) != 0) throw std::runtime_error("pipe() failed");
  for (int fd : p) {
    ::fcntl(fd, F_SETFD, FD_CLOEXEC);
    ::fcntl(fd, F_SETFL, ::fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
  }
  wakeRead_ = p[0];
  wakeWrite_ = p[1];
}

WsClient::~WsClient() {
  close();
  ::close(wakeRead_);
  ::close(wakeWrite_);
}

void WsClient::connect() {
  if (thread_.joinable()) return;
  thread_ = std::thread([this]() { run(); });
}

void WsClient::send(const Bytes& data) {
  if (!open_) return;
  {
    std::lock_guard<std::mutex> lk(outMtx_);
    outQueue_ += encodeFrame(kOpBinary, data.data(), data.size());
  }
  wake();
}

bool WsClient::isOpen() const { return open_; }

void WsClient::close() {
  stop_ = true;
  wake();
  if (!thread_.joinable()) return;
  if (thread_.get_id() == std::this_thread::get_id()) thread_.detach();  // close() from a callback
  else thread_.join();
}

void WsClient::wake() {
  const uint8_t b = 1;
  [[maybe_unused]] const ssize_t n = ::write(wakeWrite_, &b, 1);  // full pipe = already woken
}

void WsClient::run() {
  log::ThreadSinkScope logScope(&opts_.logger);
  uint16_t code = 1006;  // "abnormal closure": no close frame
  std::string reason;
  try {
    std::unique_ptr<net::Stream> stream;
    Bytes rx;
    {
      // close() during connect/handshake aborts it right away
      net::CancelScope cancel(wakeRead_);
      if (stop_) throw net::NetError("closed before connecting");
      const net::Url u = net::parseUrl(url_);
      if (u.scheme != "ws" && u.scheme != "wss") throw net::NetError("not a WebSocket URL: " + url_);
      const net::Deadline deadline = net::deadlineIn(opts_.connectTimeoutMs);
      net::ConnectOptions co;
      co.proxy = opts_.proxy;
      co.tlsCaFile = opts_.tlsCaFile;
      stream = net::connect(u.host, u.port, u.scheme == "wss", co, deadline);
      rx = upgrade(*stream, u, opts_, deadline);
    }
    open_ = true;
    if (onOpen) {
      try {
        onOpen();
      } catch (const std::exception& e) {
        log::error(std::string("WebSocket onOpen handler threw: ") + e.what());
      }
    }
    loop(*stream, std::move(rx));
    code = closeCode_;
    reason = closeReason_;
  } catch (const std::exception& e) {
    reason = e.what();
  }
  open_ = false;
  if (onClose) {
    try {
      onClose(code, reason);
    } catch (const std::exception& e) {
      log::error(std::string("WebSocket onClose handler threw: ") + e.what());
    }
  }
}

// The I/O loop. mbedTLS rule: after ssl_write returns WANT_*, the same write
// (same length) must be retried before anything else touches the session,
// so a half-done write blocks reading until it completes.
void WsClient::loop(net::Stream& s, Bytes rx) {
  std::string out;     // encoded frames being written
  size_t outOff = 0;   // written prefix of `out`
  size_t pending = 0;  // length of a write that returned WantRead/WantWrite
  bool pendingWantsRead = false;
  bool readWantsWrite = false;
  bool closeSent = false, peerClosed = false;
  net::Clock::time_point closeDeadline{};
  Bytes message;  // fragments of the current data message
  bool inMessage = false;
  uint8_t buf[16 * 1024];

  auto finish = [&](uint16_t code, std::string why) {
    closeCode_ = code;
    closeReason_ = std::move(why);
  };
  auto protocolError = [&](uint16_t code, const std::string& why) {
    finish(code, why);
    if (!closeSent) {
      out += closeFrame(code, why);
      closeSent = true;
      peerClosed = true;  // don't wait for an answer, just flush and go
    }
  };

  // Parses whole frames off `rx`; returns false once the session is over.
  auto parseFrames = [&]() {
    size_t off = 0;
    while (!peerClosed) {
      const size_t avail = rx.size() - off;
      if (avail < 2) break;
      const uint8_t* p = rx.data() + off;
      const bool fin = p[0] & 0x80;
      const uint8_t op = p[0] & 0x0f;
      const bool masked = p[1] & 0x80;
      uint64_t len = p[1] & 0x7f;
      size_t hdr = 2;
      if (len == 126) {
        if (avail < 4) break;
        len = (uint64_t(p[2]) << 8) | p[3];
        hdr = 4;
      } else if (len == 127) {
        if (avail < 10) break;
        len = 0;
        for (int i = 0; i < 8; ++i) len = (len << 8) | p[2 + i];
        hdr = 10;
      }
      if (p[0] & 0x70) return protocolError(1002, "reserved bits set");
      if (len > kMaxMessage) return protocolError(1009, "frame too large");
      const size_t maskOff = hdr;
      if (masked) hdr += 4;
      if (avail < hdr + len) break;
      Bytes payload(p + hdr, p + hdr + len);
      if (masked)
        for (size_t i = 0; i < payload.size(); ++i) payload[i] ^= p[maskOff + i % 4];
      off += hdr + len;

      if (op >= 0x8) {  // control frames
        if (!fin || len > 125) return protocolError(1002, "bad control frame");
        if (op == kOpClose) {
          uint16_t code = 1005;  // no status
          std::string why;
          if (payload.size() >= 2) {
            code = static_cast<uint16_t>((payload[0] << 8) | payload[1]);
            why.assign(payload.begin() + 2, payload.end());
          }
          finish(code, why);
          if (!closeSent) {
            out += code == 1005 ? encodeFrame(kOpClose, nullptr, 0) : closeFrame(code);
            closeSent = true;
          }
          peerClosed = true;
        } else if (op == kOpPing) {
          if (!closeSent) out += encodeFrame(kOpPong, payload.data(), payload.size());
        } else if (op != kOpPong) {
          return protocolError(1002, "unknown opcode");
        }
        continue;
      }
      if (op == kOpContinuation) {
        if (!inMessage) return protocolError(1002, "unexpected continuation frame");
        message.insert(message.end(), payload.begin(), payload.end());
        if (message.size() > kMaxMessage) return protocolError(1009, "message too large");
      } else if (op == kOpText || op == kOpBinary) {
        if (inMessage) return protocolError(1002, "expected a continuation frame");
        message = std::move(payload);
        inMessage = true;
      } else {
        return protocolError(1002, "unknown opcode");
      }
      if (fin) {
        inMessage = false;
        if (onBytes && !closeSent) {
          try {
            onBytes(std::move(message));
          } catch (const std::exception& e) {
            log::error(std::string("WebSocket onBytes handler threw: ") + e.what());
          }
        }
        message.clear();
      }
    }
    rx.erase(rx.begin(), rx.begin() + static_cast<long>(off));
  };

  parseFrames();  // frames that arrived with the handshake response
  for (;;) {
    {
      std::lock_guard<std::mutex> lk(outMtx_);
      if (!closeSent) out += outQueue_;
      outQueue_.clear();
    }
    if (stop_ && !closeSent) {
      out += closeFrame(1000);
      closeSent = true;
      open_ = false;
      finish(1000, "Normal closure");
      closeDeadline = net::Clock::now() + std::chrono::milliseconds(kCloseWaitMs);
    }

    // --- write
    bool writeBlocked = false;
    while (outOff < out.size()) {
      const size_t len = pending ? pending : out.size() - outOff;
      const net::IoResult r = s.write(reinterpret_cast<const uint8_t*>(out.data()) + outOff, len);
      if (r.status == net::Io::Ok) {
        outOff += r.n;
        pending = 0;
      } else if (r.status == net::Io::Eof) {
        if (!closeSent) finish(1006, "connection closed by the server");
        return;
      } else {
        pending = len;
        pendingWantsRead = r.status == net::Io::WantRead;
        writeBlocked = true;
        break;
      }
    }
    if (outOff == out.size()) {
      out.clear();
      outOff = 0;
    }
    if (peerClosed && out.empty()) return;  // close handshake done (our reply is out)
    if (closeSent && !peerClosed && net::Clock::now() >= closeDeadline) return;

    // --- read (never while a write is half done)
    readWantsWrite = false;
    if (!pending) {
      for (;;) {
        const net::IoResult r = s.read(buf, sizeof buf);
        if (r.status == net::Io::Ok) {
          rx.insert(rx.end(), buf, buf + r.n);
          parseFrames();
          if (peerClosed || !out.empty()) break;  // answer pings / the close first
          continue;
        }
        if (r.status == net::Io::Eof) {
          if (!closeSent) finish(1006, "connection closed by the server");
          return;
        }
        readWantsWrite = r.status == net::Io::WantWrite;
        break;
      }
      if (!out.empty() || peerClosed) continue;
      if (s.hasPending()) continue;
    }

    // --- wait
    short events;
    if (writeBlocked) events = pendingWantsRead ? POLLIN : POLLOUT;
    else events = static_cast<short>(POLLIN | (readWantsWrite ? POLLOUT : 0));
    int timeout = -1;
    if (closeSent)
      timeout = static_cast<int>(std::max<long long>(
          0, std::chrono::duration_cast<std::chrono::milliseconds>(closeDeadline - net::Clock::now()).count()));
    pollfd fds[2] = {{s.fd(), events, 0}, {wakeRead_, POLLIN, 0}};
    const int rc = ::poll(fds, 2, timeout);
    if (rc < 0 && errno != EINTR) throw net::NetError("poll failed");
    if (rc > 0 && fds[1].revents) {
      uint8_t drain[64];
      while (::read(wakeRead_, drain, sizeof drain) > 0) {
      }
    }
  }
}

}  // namespace wa::socket
