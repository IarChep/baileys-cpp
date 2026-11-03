#include "utils/http.h"

#include <zlib.h>

#include <cctype>
#include <cstring>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <vector>

#include "common.h"
#include "net/net.h"
#include "net/sockets.h"

namespace wa::utils {

namespace {

std::string lower(std::string s) {
  for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

std::string trim(const std::string& s) {
  const size_t b = s.find_first_not_of(" \t");
  if (b == std::string::npos) return "";
  return s.substr(b, s.find_last_not_of(" \t") - b + 1);
}

// Buffered reads with an inactivity timeout per read.
class Reader {
 public:
  Reader(net::Stream& s, int timeoutMs) : s_(s), timeoutMs_(timeoutMs) {}

  // false at end of stream
  bool fill() {
    uint8_t tmp[16 * 1024];
    const size_t n = orThrow(net::readSome(s_, tmp, net::deadlineIn(timeoutMs_)));
    if (n == 0) return false;
    buf_.append(reinterpret_cast<const char*>(tmp), n);
    return true;
  }
  std::string line() {
    for (;;) {
      if (const size_t nl = buf_.find("\r\n", pos_); nl != std::string::npos) {
        std::string l = buf_.substr(pos_, nl - pos_);
        pos_ = nl + 2;
        compact();
        return l;
      }
      if (buf_.size() - pos_ > 64 * 1024) throw WaError("HTTP header line too long", net::kNetFailed, "net");
      if (!fill()) throw WaError("connection closed in the HTTP response head", net::kNetFailed, "net");
    }
  }
  // Up to `max` bytes (at least 1); empty at end of stream.
  std::string some(size_t max) {
    if (pos_ == buf_.size() && !fill()) return {};
    const size_t n = std::min(max, buf_.size() - pos_);
    std::string out = buf_.substr(pos_, n);
    pos_ += n;
    compact();
    return out;
  }

 private:
  void compact() {
    if (pos_ == buf_.size()) {
      buf_.clear();
      pos_ = 0;
    } else if (pos_ > 64 * 1024) {
      buf_.erase(0, pos_);
      pos_ = 0;
    }
  }
  net::Stream& s_;
  int timeoutMs_;
  std::string buf_;
  size_t pos_ = 0;
};

// gzip / zlib / raw deflate, fed piece by piece.
class Inflater {
 public:
  explicit Inflater(bool raw) {
    std::memset(&z_, 0, sizeof z_);
    if (inflateInit2(&z_, raw ? -15 : 15 + 32) != Z_OK) throw std::runtime_error("inflateInit2 failed");
  }
  ~Inflater() { inflateEnd(&z_); }
  Inflater(const Inflater&) = delete;
  Inflater& operator=(const Inflater&) = delete;
  std::string feed(const std::string& in) {
    std::string out;
    z_.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(in.data()));
    z_.avail_in = static_cast<uInt>(in.size());
    char tmp[32 * 1024];
    while (z_.avail_in > 0 && !done_) {
      z_.next_out = reinterpret_cast<Bytef*>(tmp);
      z_.avail_out = sizeof tmp;
      const int rc = inflate(&z_, Z_NO_FLUSH);
      if (rc != Z_OK && rc != Z_STREAM_END && rc != Z_BUF_ERROR) throw WaError("bad compressed HTTP body", net::kNetFailed, "net");
      out.append(tmp, sizeof tmp - z_.avail_out);
      if (rc == Z_STREAM_END) done_ = true;
      if (rc == Z_BUF_ERROR) break;
    }
    return out;
  }

 private:
  z_stream z_;
  bool done_ = false;
};

std::string resolveLocation(const net::Url& base, const std::string& loc) {
  if (loc.find("://") != std::string::npos) return loc;
  const std::string origin = base.scheme + "://" + net::hostHeader(base);
  if (loc.rfind("//", 0) == 0) return base.scheme + ":" + loc;
  if (!loc.empty() && loc[0] == '/') return origin + loc;
  std::string dir = base.target.substr(0, base.target.find('?'));
  dir = dir.substr(0, dir.rfind('/') + 1);
  return origin + dir + loc;
}

// Idle keep-alive connections, shared by every thread (each one is used by
// one request at a time: taken out, put back when its response is read).
struct Idle {
  std::string key;
  std::unique_ptr<net::Stream> stream;
  net::Clock::time_point since;
};
std::mutex idleMtx;
std::vector<Idle> idle;
constexpr auto kIdleFor = std::chrono::seconds(60);
constexpr size_t kIdlePerKey = 2;

// An idle connection has nothing to say: readable = the server closed it (or junk).
bool stillOpen(net::Stream& s) {
  if (s.hasPending()) return false;
  net::sock::PollFd p{s.fd(), net::sock::kReadable, 0};
  return net::sock::poll(&p, 1, 0) == 0;
}

std::unique_ptr<net::Stream> takeIdle(const std::string& key) {
  std::lock_guard<std::mutex> lk(idleMtx);
  const auto now = net::Clock::now();
  for (size_t i = 0; i < idle.size();) {
    if (now - idle[i].since > kIdleFor || idle[i].key != key) {
      if (now - idle[i].since > kIdleFor) idle.erase(idle.begin() + static_cast<long>(i));
      else ++i;
      continue;
    }
    std::unique_ptr<net::Stream> s = std::move(idle[i].stream);
    idle.erase(idle.begin() + static_cast<long>(i));
    if (stillOpen(*s)) return s;
  }
  return nullptr;
}

void putIdle(const std::string& key, std::unique_ptr<net::Stream> s) {
  std::lock_guard<std::mutex> lk(idleMtx);
  size_t same = 0;
  for (const Idle& i : idle) same += i.key == key;
  if (same < kIdlePerKey) idle.push_back({key, std::move(s), net::Clock::now()});
}

bool isRedirect(int status) {
  return status == 301 || status == 302 || status == 303 || status == 307 || status == 308;
}

}  // namespace

std::string resolveTlsCaFile(const std::string& configured) { return orThrow(net::resolveTlsCaFile(configured)); }

HttpResult httpRequest(const std::string& method, const std::string& url, const std::string& body,
                       const HttpOptions& opts, const std::function<void(const std::string&)>& onChunk) {
  HttpResult out;
  std::string curMethod = method, curUrl = url, curBody = body;
  const int timeoutMs = opts.timeoutSecs * 1000;
  try {
    for (int redirects = 0;; ++redirects) {
      const net::Url u = orThrow(net::parseUrl(curUrl));
      if (u.scheme != "http" && u.scheme != "https") throw WaError("unsupported URL scheme: " + u.scheme, net::kNetFailed, "net");
      net::ConnectOptions co;
      co.proxy = opts.proxy;
      co.tlsCaFile = opts.tlsCaFile;
      const std::string poolKey = u.scheme + "://" + net::hostHeader(u) + "|" + opts.proxy + "|" + opts.tlsCaFile;
      std::unique_ptr<net::Stream> s = opts.keepAlive ? takeIdle(poolKey) : nullptr;
      const bool reused = s != nullptr;
      if (!s) s = orThrow(net::connect(u.host, u.port, u.scheme == "https", co, net::deadlineIn(timeoutMs)));

      std::string req = curMethod + " " + u.target + " HTTP/1.1\r\n";
      std::map<std::string, std::string> lowerNames;
      for (const auto& [k, v] : opts.headers) lowerNames[lower(k)] = v;
      if (!lowerNames.count("host")) req += "Host: " + net::hostHeader(u) + "\r\n";
      req += opts.keepAlive ? "Connection: keep-alive\r\n" : "Connection: close\r\n";
      if (opts.decompress && !lowerNames.count("accept-encoding")) req += "Accept-Encoding: gzip, deflate\r\n";
      if (!lowerNames.count("accept")) req += "Accept: */*\r\n";  // as fetch sends
      if (!lowerNames.count("user-agent")) req += "User-Agent: baileys-cpp\r\n";
      for (const auto& [k, v] : opts.headers) {
        if (lower(k) == "content-length") continue;
        if (curMethod == "GET" && curBody.empty() && lower(k) == "content-type") continue;
        req += k + ": " + v + "\r\n";
      }
      const bool sendsBody = !curBody.empty() || curMethod == "POST" || curMethod == "PUT" || curMethod == "PATCH";
      if (sendsBody) {
        req += "Content-Length: " + std::to_string(curBody.size()) + "\r\n";
        if (!curBody.empty() && !lowerNames.count("content-type")) req += "Content-Type: application/octet-stream\r\n";
      }
      req += "\r\n";
      std::unique_ptr<Reader> reader;
      std::string firstLine;
      auto send = [&] {
        orThrow(net::writeAll(*s, req, net::deadlineIn(timeoutMs)));
        const std::string_view all(curBody);
        for (size_t at = 0; at < all.size();) {  // in pieces: each has its own deadline and reports progress
          const size_t n = std::min<size_t>(64 * 1024, all.size() - at);
          orThrow(net::writeAll(*s, all.substr(at, n), net::deadlineIn(timeoutMs)));
          at += n;
          if (opts.onSent) opts.onSent(at, all.size());
        }
        reader = std::make_unique<Reader>(*s, timeoutMs);
        firstLine = reader->line();
      };
      try {
        send();
      } catch (const WaError& e) {
        // A reused connection the server closed meanwhile: once more on a new
        // one, when repeating the request is harmless.
        if (e.data != "net" || !reused || (curMethod != "GET" && curMethod != "HEAD")) throw;
        s = orThrow(net::connect(u.host, u.port, u.scheme == "https", co, net::deadlineIn(timeoutMs)));
        send();
      }
      Reader& r = *reader;
      int status = 0;
      HttpHeaders headers;
      std::map<std::string, std::string> lowerHeaders;
      std::string statusLine = std::move(firstLine);
      bool firstResponse = true;
      do {  // skip interim 1xx responses
        headers.clear();
        lowerHeaders.clear();
        if (!firstResponse) statusLine = r.line();
        firstResponse = false;
        const size_t sp = statusLine.find(' ');
        if (statusLine.rfind("HTTP/", 0) != 0 || sp == std::string::npos)
          throw WaError("bad HTTP status line: " + statusLine.substr(0, 80), net::kNetFailed, "net");
        status = std::atoi(statusLine.c_str() + sp + 1);
        for (std::string l = r.line(); !l.empty(); l = r.line()) {
          const size_t colon = l.find(':');
          if (colon == std::string::npos) continue;
          const std::string name = trim(l.substr(0, colon)), value = trim(l.substr(colon + 1));
          auto& slot = headers[name];
          slot = slot.empty() ? value : slot + ", " + value;
          lowerHeaders[lower(name)] = slot;
        }
      } while (status >= 100 && status < 200);

      if (opts.followRedirects && isRedirect(status) && lowerHeaders.count("location")) {
        if (redirects >= 10) throw WaError("too many redirects", net::kNetFailed, "net");
        curUrl = resolveLocation(u, lowerHeaders["location"]);
        if (status == 303 || ((status == 301 || status == 302) && curMethod == "POST")) {
          curMethod = "GET";
          curBody.clear();
        }
        continue;
      }

      out.status = status;
      out.headers = headers;
      const bool stream = onChunk && status >= 200 && status < 300;
      std::unique_ptr<Inflater> inflater;
      const std::string encoding = lower(lowerHeaders["content-encoding"]);
      if (opts.decompress && (encoding == "gzip" || encoding == "x-gzip" || encoding == "deflate"))
        inflater = std::make_unique<Inflater>(false);
      auto deliver = [&](const std::string& piece) {
        const std::string data = inflater ? inflater->feed(piece) : piece;
        if (data.empty()) return;
        if (stream) onChunk(data);
        else out.body += data;
      };

      const bool keep = opts.keepAlive && statusLine.rfind("HTTP/1.1", 0) == 0 &&
                        lower(lowerHeaders["connection"]).find("close") == std::string::npos;
      if (curMethod == "HEAD" || status == 204 || status == 304) {
        if (keep) putIdle(poolKey, std::move(s));
        return out;
      }
      if (lower(lowerHeaders["transfer-encoding"]).find("chunked") != std::string::npos) {
        for (;;) {
          const std::string sizeLine = r.line();
          const auto chunk = parseUint(std::string_view(sizeLine).substr(0, sizeLine.find(';')), 16);
          if (!chunk) throw WaError("bad chunk size: " + sizeLine.substr(0, 40), net::kNetFailed, "net");
          const size_t size = *chunk;
          if (size == 0) {
            while (!r.line().empty()) {  // trailers
            }
            break;
          }
          size_t left = size;
          while (left > 0) {
            const std::string piece = r.some(left);
            if (piece.empty()) throw WaError("connection closed in a chunked body", net::kNetFailed, "net");
            left -= piece.size();
            deliver(piece);
          }
          if (!r.line().empty()) throw WaError("bad chunked encoding", net::kNetFailed, "net");
        }
      } else if (lowerHeaders.count("content-length")) {
        const auto length = parseUint(lowerHeaders["content-length"]);
        if (!length) throw WaError("bad Content-Length: " + lowerHeaders["content-length"], net::kNetFailed, "net");
        size_t left = *length;
        while (left > 0) {
          const std::string piece = r.some(std::min<size_t>(left, 64 * 1024));
          if (piece.empty()) throw WaError("connection closed before the end of the body", net::kNetFailed, "net");
          left -= piece.size();
          deliver(piece);
        }
      } else {
        for (std::string piece = r.some(64 * 1024); !piece.empty(); piece = r.some(64 * 1024)) deliver(piece);
        return out;  // read to the end: nothing to reuse
      }
      if (keep) putIdle(poolKey, std::move(s));
      return out;
    }
  } catch (const std::exception& e) {
    out.error = e.what();
  }
  return out;
}

}  // namespace wa::utils
