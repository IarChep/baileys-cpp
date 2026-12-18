#include "socket/ws_client.h"

#include <mbedtls/sha1.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <utility>

#include "crypto/cipher.h"
#include "logger.h"
#include "net/net.h"
#include "net/sockets.h"

namespace wa::socket {

namespace {

constexpr uint8_t kOpContinuation = 0x0, kOpText = 0x1, kOpBinary = 0x2, kOpClose = 0x8, kOpPing = 0x9, kOpPong = 0xA;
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

// Masking keys (RFC 6455 5.3: unpredictable), drawn from the CSPRNG in
// batches.
void maskKey(uint8_t out[4]) {
  static std::mutex m;
  static Bytes pool;
  static size_t used = 0;
  std::lock_guard<std::mutex> lk(m);
  if (used + 4 > pool.size()) {
    pool = crypto::randomBytes(1024);
    used = 0;
  }
  std::memcpy(out, pool.data() + used, 4);
  used += 4;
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
  uint8_t mask[4];
  maskKey(mask);
  f.append(reinterpret_cast<const char*>(mask), 4);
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

// RFC 6455 7.4: codes a peer may send.
bool validCloseCode(uint16_t c) {
  return (c >= 1000 && c <= 1003) || (c >= 1007 && c <= 1014) || (c >= 3000 && c <= 4999);
}

// Well-formed UTF-8 (RFC 3629: no overlongs, surrogates or > U+10FFFF).
bool validUtf8(const uint8_t* s, size_t n) {
  size_t i = 0;
  while (i < n) {
    const uint8_t c = s[i];
    if (c < 0x80) {
      ++i;
      continue;
    }
    size_t len;
    uint32_t cp;
    if ((c & 0xE0) == 0xC0) len = 2, cp = c & 0x1F;
    else if ((c & 0xF0) == 0xE0) len = 3, cp = c & 0x0F;
    else if ((c & 0xF8) == 0xF0) len = 4, cp = c & 0x07;
    else return false;
    if (i + len > n) return false;
    for (size_t k = 1; k < len; ++k) {
      if ((s[i + k] & 0xC0) != 0x80) return false;
      cp = (cp << 6) | (s[i + k] & 0x3F);
    }
    if ((len == 2 && cp < 0x80) || (len == 3 && cp < 0x800) || (len == 4 && cp < 0x10000) || cp > 0x10FFFF ||
        (cp >= 0xD800 && cp <= 0xDFFF))
      return false;
    i += len;
  }
  return true;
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
    const size_t n = net::readSome(s, buf, deadline);
    if (n == 0) throw net::NetError("connection closed during the WebSocket handshake");
    head.append(reinterpret_cast<const char*>(buf), n);
    end = head.find("\r\n\r\n");
    if (end != std::string::npos) break;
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
  // RFC 6455 4.1: the client checks all of these
  if (lower(headers["upgrade"]) != "websocket") throw net::NetError("WebSocket handshake: bad Upgrade header");
  if (lower(headers["connection"]).find("upgrade") == std::string::npos)
    throw net::NetError("WebSocket handshake: bad Connection header");
  if (headers["sec-websocket-accept"] != acceptKey(key))
    throw net::NetError("WebSocket handshake: bad Sec-WebSocket-Accept");
  if (!headers["sec-websocket-extensions"].empty())  // none offered
    throw net::NetError("WebSocket handshake: unrequested extension " + headers["sec-websocket-extensions"]);
  if (!headers["sec-websocket-protocol"].empty())  // none offered
    throw net::NetError("WebSocket handshake: unrequested subprotocol " + headers["sec-websocket-protocol"]);
  return rest;
}

}  // namespace

std::string resolveTlsCaFile(const std::string& configured) { return net::resolveTlsCaFile(configured); }

WsClient::WsClient(std::string url, WsOptions opts) : url_(std::move(url)), opts_(std::move(opts)) {
  if (!net::sock::wakePair(wakeRead_, wakeWrite_)) throw std::runtime_error("cannot make the wake pair");
}

WsClient::~WsClient() {
  close();
  net::sock::close(wakeRead_);
  net::sock::close(wakeWrite_);
}

void WsClient::connect() {
  if (thread_.joinable()) return;
  thread_ = std::thread([this]() {
    setThreadName("wa-ws");
    run();
  });
}

void WsClient::send(const Bytes& data) {
  if (!open_) return;
  std::string frame = encodeFrame(kOpBinary, data.data(), data.size());
  std::lock_guard<std::mutex> lk(ioMtx_);
  if (!stream_ || closeSent_) return;
  const bool idle = outOff_ == out_.size();
  out_ += frame;
  // Written right here when nothing is queued (no hop to the I/O thread);
  // what the socket does not take yet is left to the I/O thread.
  if (idle) {
    try {
      flushLocked(*stream_);
    } catch (const std::exception&) {
      // the I/O thread hits the same error on its next call and closes
    }
  }
  if (outOff_ != out_.size()) wake();
}

bool WsClient::isOpen() const noexcept { return open_; }

void WsClient::close() {
  stop_ = true;
  wake();
  if (!thread_.joinable()) return;
  if (thread_.get_id() == std::this_thread::get_id()) thread_.detach();  // close() from a callback
  else thread_.join();
}

void WsClient::wake() { net::sock::wakeSignal(wakeWrite_); }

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
      auto since = [](net::Clock::time_point t) {
        return static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(net::Clock::now() - t).count());
      };
      // A mobile link now and then stalls one step (a DNS answer, the TLS handshake, the upgrade)
      // for 4-9 s - a lost packet and its slow retransmission - where the whole connect takes
      // about 1.5 s. The first two tries are given up after kTryMs and begun again on a new
      // connection (a new TCP connection does not wait for the old one's retransmits); the last
      // has what is left of the deadline, so a slow but working link is not made worse.
      constexpr int kTryMs[] = {5'000, 6'000};
      for (int attempt = 0;; ++attempt) {
        attempts = attempt + 1;
        const bool last = attempt >= 2;
        const net::Deadline until = last ? deadline : std::min(deadline, net::deadlineIn(kTryMs[attempt]));
        net::ConnectOptions::Times times;
        co.times = &times;
        try {
          stream = net::connect(u.host, u.port, u.scheme == "wss", co, until);
          dnsMs = times.dnsMs;
          tcpMs = times.tcpMs;
          tlsMs = times.tlsMs;
          const auto upgrading = net::Clock::now();
          rx = upgrade(*stream, u, opts_, until);
          upgradeMs = since(upgrading);
          break;
        } catch (const net::NetError& e) {
          const bool timedOut = std::string(e.what()).find("timed out") != std::string::npos;
          if (last || stop_ || !timedOut || net::Clock::now() >= deadline) throw;
          stream.reset();
          log::info(std::string("WebSocket connect stalled (") + e.what() + "), trying again");
        }
      }
    }
    const ScopeExit detach([this] {  // send() stops touching the stream when it goes away
      std::lock_guard<std::mutex> lk(ioMtx_);
      stream_ = nullptr;
    });
    {
      std::lock_guard<std::mutex> lk(ioMtx_);
      stream_ = stream.get();  // from here on send() writes (onOpen sends the Noise hello)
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

net::Io WsClient::flushLocked(net::Stream& s) {
  while (outOff_ < out_.size()) {
    const net::IoResult r = s.write({reinterpret_cast<const uint8_t*>(out_.data()) + outOff_, out_.size() - outOff_});
    if (r.status != net::Io::Ok) return r.status;
    outOff_ += r.n;
  }
  out_.clear();
  outOff_ = 0;
  return net::Io::Ok;
}

// The I/O loop: under ioMtx_ it writes what the socket takes (send() also
// writes directly when idle) and reads what is there; then it hands complete
// messages to onBytes without the lock and waits for the socket or the wake
// pipe (send() blocked, close()). A write that could not finish is retried
// from the same offset (net::Stream's contract).
void WsClient::loop(net::Stream& s, Bytes rx) {
  bool peerClosed = false;
  net::Clock::time_point closeDeadline{};
  Bytes message;  // fragments of the current data message
  bool inMessage = false;
  bool textMessage = false;
  std::vector<Bytes> inbox;  // complete messages, delivered outside the lock
  uint8_t buf[16 * 1024];

  auto finish = [&](uint16_t code, std::string why) {
    closeCode_ = code;
    closeReason_ = std::move(why);
  };
  // (ioMtx_ held) fails the connection: close frame with `code`, then go.
  auto protocolError = [&](uint16_t code, const std::string& why) {
    finish(code, why);
    if (!closeSent_) {
      out_ += closeFrame(code, why);
      closeSent_ = true;
    }
    peerClosed = true;  // don't wait for an answer, just flush and go
  };

  // (ioMtx_ held) parses whole frames off `rx`.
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
      if (masked) return protocolError(1002, "masked frame from the server");  // RFC 6455 5.1
      if (len > kMaxMessage) return protocolError(1009, "frame too large");
      if (avail < hdr + len) break;
      const uint8_t* payload = p + hdr;
      off += hdr + len;

      if (op >= 0x8) {  // control frames
        if (!fin || len > 125) return protocolError(1002, "bad control frame");
        if (op == kOpClose) {
          uint16_t code = 1005;  // no status
          std::string why;
          if (len == 1) return protocolError(1002, "bad close frame");
          if (len >= 2) {
            code = static_cast<uint16_t>((payload[0] << 8) | payload[1]);
            why.assign(payload + 2, payload + len);
            if (!validCloseCode(code)) return protocolError(1002, "bad close code");
            if (!validUtf8(reinterpret_cast<const uint8_t*>(why.data()), why.size()))
              return protocolError(1007, "close reason is not UTF-8");
          }
          finish(code, why);
          if (!closeSent_) {
            out_ += code == 1005 ? encodeFrame(kOpClose, nullptr, 0) : closeFrame(code);
            closeSent_ = true;
          }
          peerClosed = true;
        } else if (op == kOpPing) {
          if (!closeSent_) out_ += encodeFrame(kOpPong, payload, len);
        } else if (op != kOpPong) {
          return protocolError(1002, "unknown opcode");
        }
        continue;
      }
      if (op == kOpContinuation) {
        if (!inMessage) return protocolError(1002, "unexpected continuation frame");
        if (message.size() + len > kMaxMessage) return protocolError(1009, "message too large");
        message.insert(message.end(), payload, payload + len);
      } else if (op == kOpText || op == kOpBinary) {
        if (inMessage) return protocolError(1002, "expected a continuation frame");
        message.assign(payload, payload + len);
        inMessage = true;
        textMessage = op == kOpText;
      } else {
        return protocolError(1002, "unknown opcode");
      }
      if (fin) {
        inMessage = false;
        if (textMessage && !validUtf8(message.data(), message.size()))
          return protocolError(1007, "text message is not UTF-8");
        if (!closeSent_) inbox.push_back(std::move(message));
        message = Bytes();
      }
    }
    if (off == rx.size()) rx.clear();
    else if (off) rx.erase(rx.begin(), rx.begin() + static_cast<long>(off));
  };

  auto deliver = [&]() {
    for (Bytes& m : inbox) {
      if (!onBytes) break;
      try {
        onBytes(std::move(m));
      } catch (const std::exception& e) {
        log::error(std::string("WebSocket onBytes handler threw: ") + e.what());
      }
    }
    inbox.clear();
  };

  {
    std::lock_guard<std::mutex> lk(ioMtx_);
    parseFrames();  // frames that arrived with the handshake response
  }
  deliver();

  for (;;) {
    bool writeWantsOut = false, readWantsOut = false, ended = false, newOutput = false, pending = false;
    bool moreToRead = false;
    {
      std::lock_guard<std::mutex> lk(ioMtx_);
      if (stop_ && !closeSent_) {
        out_ += closeFrame(1000);
        closeSent_ = true;
        open_ = false;
        finish(1000, "Normal closure");
        closeDeadline = net::Clock::now() + std::chrono::milliseconds(kCloseWaitMs);
      }
      // --- write as much as the socket takes (a blocked write never stops
      // reading: the peer may itself be blocked writing to us)
      const net::Io w = flushLocked(s);
      if (w == net::Io::Eof) {
        if (!closeSent_) finish(1006, "connection closed by the server");
        return;
      }
      writeWantsOut = w == net::Io::WantWrite;
      if (outOff_ > (1u << 20)) {  // keep only the unsent tail
        out_.erase(0, outOff_);
        outOff_ = 0;
      }
      if (peerClosed && out_.empty()) ended = true;  // close handshake done (our reply is out)
      else if (closeSent_ && !peerClosed && net::Clock::now() >= closeDeadline) ended = true;

      // --- read what is there (bounded, so messages get delivered promptly)
      for (int reads = 0; !ended; ++reads) {
        if (reads == 64) {
          moreToRead = true;
          break;
        }
        const net::IoResult r = s.read(buf);
        if (r.status == net::Io::Ok) {
          const size_t before = out_.size();
          rx.insert(rx.end(), buf, buf + r.n);
          parseFrames();
          if (out_.size() != before) newOutput = true;  // pongs / the close reply
          if (peerClosed) break;
          continue;
        }
        if (r.status == net::Io::Eof) {
          if (!closeSent_) finish(1006, "connection closed by the server");
          ended = true;
          break;
        }
        readWantsOut = r.status == net::Io::WantWrite;
        break;
      }
      pending = s.hasPending() || (!writeWantsOut && outOff_ != out_.size());
    }
    deliver();
    if (ended) return;
    // The socket was read dry: go straight to poll() rather than taking the
    // lock again, which would stall a send() right after a delivery.
    if (peerClosed || newOutput || pending || moreToRead) continue;

    // --- wait for the socket, or for send() (blocked) / close()
    const short events =
        static_cast<short>(net::sock::kReadable | (writeWantsOut || readWantsOut ? net::sock::kWritable : 0));
    int timeout = -1;
    if (closeSent_)
      timeout = static_cast<int>(std::max<long long>(
          0, std::chrono::duration_cast<std::chrono::milliseconds>(closeDeadline - net::Clock::now()).count()));
    net::sock::PollFd fds[2] = {{s.fd(), events, 0}, {wakeRead_, net::sock::kReadable, 0}};
    const int rc = net::sock::poll(fds, 2, timeout);
    if (rc < 0 && !net::sock::interrupted(net::sock::lastError())) throw net::NetError("poll failed");
    if (rc > 0 && fds[1].revents) net::sock::wakeDrain(wakeRead_);
  }
}

}  // namespace wa::socket
