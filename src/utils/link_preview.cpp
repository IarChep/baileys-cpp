#include "utils/link_preview.h"

#include <algorithm>
#include <cctype>
#include <regex>
#include <set>

#include "common.h"
#include "logger.h"
#include "utils/http.h"
#include "utils/image.h"
#include "wa_error.h"

namespace wa::utils {

namespace {

std::string lower(std::string s) {
  for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

void appendUtf8(std::string& out, uint32_t cp) {
  if (cp < 0x80) {
    out += static_cast<char>(cp);
  } else if (cp < 0x800) {
    out += static_cast<char>(0xc0 | (cp >> 6));
    out += static_cast<char>(0x80 | (cp & 0x3f));
  } else if (cp < 0x10000) {
    out += static_cast<char>(0xe0 | (cp >> 12));
    out += static_cast<char>(0x80 | ((cp >> 6) & 0x3f));
    out += static_cast<char>(0x80 | (cp & 0x3f));
  } else {
    out += static_cast<char>(0xf0 | (cp >> 18));
    out += static_cast<char>(0x80 | ((cp >> 12) & 0x3f));
    out += static_cast<char>(0x80 | ((cp >> 6) & 0x3f));
    out += static_cast<char>(0x80 | (cp & 0x3f));
  }
}

// HTML character references (the common named ones + numeric), as cheerio decodes them.
std::string decodeEntities(const std::string& s) {
  static const std::map<std::string, uint32_t> named = {
      {"amp", '&'},     {"lt", '<'},      {"gt", '>'},       {"quot", '"'},      {"apos", '\''},    {"nbsp", 0xa0},
      {"copy", 0xa9},   {"reg", 0xae},    {"trade", 0x2122}, {"hellip", 0x2026}, {"mdash", 0x2014}, {"ndash", 0x2013},
      {"laquo", 0xab},  {"raquo", 0xbb},  {"lsquo", 0x2018}, {"rsquo", 0x2019},  {"ldquo", 0x201c}, {"rdquo", 0x201d},
      {"bull", 0x2022}, {"middot", 0xb7}, {"euro", 0x20ac}};
  std::string out;
  for (size_t i = 0; i < s.size(); ++i) {
    if (s[i] != '&') {
      out += s[i];
      continue;
    }
    const size_t semi = s.find(';', i);
    if (semi == std::string::npos || semi - i > 12) {
      out += s[i];
      continue;
    }
    const std::string name = s.substr(i + 1, semi - i - 1);
    uint32_t cp = 0;
    bool ok = false;
    if (!name.empty() && name[0] == '#') {
      const bool hex = name.size() > 1 && (name[1] == 'x' || name[1] == 'X');
      if (const auto v = parseUint(std::string_view(name).substr(hex ? 2 : 1), hex ? 16 : 10); v && *v < 0x110000) {
        cp = static_cast<uint32_t>(*v);
        ok = cp > 0;
      }
    } else if (auto it = named.find(name); it != named.end()) {
      cp = it->second;
      ok = true;
    }
    if (!ok) {
      out += s[i];
      continue;
    }
    appendUtf8(out, cp);
    i = semi;
  }
  return out;
}

struct Tag {
  std::string name;                          // lower-case
  std::map<std::string, std::string> attrs;  // lower-case names, decoded values (first wins)
};

// A forgiving start-tag scanner (comments, scripts and styles skipped).
std::vector<Tag> scanTags(const std::string& html, std::string* titleText) {
  std::vector<Tag> tags;
  size_t i = 0;
  const size_t n = html.size();
  bool titleDone = false;
  while (i < n) {
    const size_t lt = html.find('<', i);
    if (lt == std::string::npos) break;
    if (html.compare(lt, 4, "<!--") == 0) {
      const size_t end = html.find("-->", lt + 4);
      i = end == std::string::npos ? n : end + 3;
      continue;
    }
    size_t j = lt + 1;
    if (j < n && (html[j] == '/' || html[j] == '!' || html[j] == '?')) {
      const size_t gt = html.find('>', j);
      i = gt == std::string::npos ? n : gt + 1;
      continue;
    }
    size_t nameEnd = j;
    while (nameEnd < n &&
           (std::isalnum(static_cast<unsigned char>(html[nameEnd])) || html[nameEnd] == '-' || html[nameEnd] == ':'))
      ++nameEnd;
    if (nameEnd == j) {
      i = j;
      continue;
    }
    Tag tag;
    tag.name = lower(html.substr(j, nameEnd - j));
    size_t k = nameEnd;
    while (k < n && html[k] != '>') {
      while (k < n && (std::isspace(static_cast<unsigned char>(html[k])) || html[k] == '/')) ++k;
      if (k >= n || html[k] == '>') break;
      size_t an = k;
      while (an < n && !std::isspace(static_cast<unsigned char>(html[an])) && html[an] != '=' && html[an] != '>' &&
             html[an] != '/')
        ++an;
      std::string attr = lower(html.substr(k, an - k));
      k = an;
      while (k < n && std::isspace(static_cast<unsigned char>(html[k]))) ++k;
      std::string value;
      if (k < n && html[k] == '=') {
        ++k;
        while (k < n && std::isspace(static_cast<unsigned char>(html[k]))) ++k;
        if (k < n && (html[k] == '"' || html[k] == '\'')) {
          const char q = html[k];
          const size_t end = html.find(q, k + 1);
          value = html.substr(k + 1, (end == std::string::npos ? n : end) - k - 1);
          k = end == std::string::npos ? n : end + 1;
        } else {
          const size_t vs = k;
          while (k < n && !std::isspace(static_cast<unsigned char>(html[k])) && html[k] != '>') ++k;
          value = html.substr(vs, k - vs);
        }
      }
      if (!attr.empty()) tag.attrs.emplace(attr, decodeEntities(value));
    }
    i = k < n ? k + 1 : n;
    if (tag.name == "script" || tag.name == "style") {  // raw text
      const size_t end = lower(html.substr(i, std::min<size_t>(n - i, 1 << 20))).find("</" + tag.name);
      i = end == std::string::npos ? n : i + end;
    } else if (tag.name == "title" && titleText && !titleDone) {
      const size_t end = lower(html.substr(i, std::min<size_t>(n - i, 1 << 16))).find("</title");
      *titleText = decodeEntities(html.substr(i, end == std::string::npos ? 0 : end));
      titleDone = true;
    }
    tags.push_back(std::move(tag));
  }
  return tags;
}

std::string origin(const std::string& url) {
  const size_t scheme = url.find("://");
  if (scheme == std::string::npos) return url;
  const size_t path = url.find_first_of("/?#", scheme + 3);
  return path == std::string::npos ? url : url.substr(0, path);
}

std::string hostOf(const std::string& url) {
  const size_t scheme = url.find("://");
  std::string rest = scheme == std::string::npos ? url : url.substr(scheme + 3);
  rest = rest.substr(0, rest.find_first_of("/?#"));
  if (const size_t at = rest.rfind('@'); at != std::string::npos) rest = rest.substr(at + 1);
  if (!rest.empty() && rest[0] == '[') return lower(rest.substr(1, rest.find(']') - 1));
  return lower(rest.substr(0, rest.find(':')));
}

// RFC 3986 remove_dot_segments on the path of an absolute URL.
std::string normalizePath(const std::string& url) {
  const size_t scheme = url.find("://");
  if (scheme == std::string::npos) return url;
  const size_t pathStart = url.find('/', scheme + 3);
  if (pathStart == std::string::npos) return url;
  const size_t pathEnd = url.find_first_of("?#", pathStart);
  const std::string path =
      url.substr(pathStart, pathEnd == std::string::npos ? std::string::npos : pathEnd - pathStart);
  std::vector<std::string> out;
  size_t i = 1;
  bool trailing = false;
  while (i <= path.size()) {
    size_t j = path.find('/', i);
    if (j == std::string::npos) j = path.size();
    const std::string seg = path.substr(i, j - i);
    trailing = j == path.size() && (seg == "." || seg == "..");
    if (seg == "..") {
      if (!out.empty()) out.pop_back();
    } else if (seg != ".") {
      out.push_back(seg);
    }
    i = j + 1;
  }
  std::string norm;
  for (const auto& seg : out) norm += "/" + seg;
  if (norm.empty() || trailing) norm += "/";
  return url.substr(0, pathStart) + norm + (pathEnd == std::string::npos ? "" : url.substr(pathEnd));
}

}  // namespace

std::string resolveUrl(const std::string& ref, const std::string& base) {
  static const std::regex absolute("^[a-zA-Z][a-zA-Z0-9+.-]*:");
  if (std::regex_search(ref, absolute)) return normalizePath(ref);
  const size_t scheme = base.find("://");
  if (ref.rfind("//", 0) == 0)
    return normalizePath((scheme == std::string::npos ? "https:" : base.substr(0, scheme + 1)) + ref);
  if (!ref.empty() && ref[0] == '/') return normalizePath(origin(base) + ref);
  if (!ref.empty() && (ref[0] == '?' || ref[0] == '#')) return base.substr(0, base.find(ref[0])) + ref;
  std::string dir = base.substr(0, base.find_first_of("?#"));
  const size_t slash = dir.rfind('/');
  if (scheme == std::string::npos || slash < scheme + 3) dir = origin(base) + "/";
  else dir = dir.substr(0, slash + 1);
  return normalizePath(dir + ref);
}

LinkPreviewInfo parseLinkPreviewHtml(const std::string& html, const std::string& url) {
  std::string titleText;
  const std::vector<Tag> tags = scanTags(html, &titleText);
  // meta[attr='type'] content (the first match)
  auto meta = [&](const std::string& type, const std::string& attr) -> std::optional<std::string> {
    for (const Tag& t : tags) {
      if (t.name != "meta") continue;
      auto a = t.attrs.find(attr);
      if (a == t.attrs.end() || a->second != type) continue;
      auto c = t.attrs.find("content");
      return c == t.attrs.end() ? std::nullopt : std::optional<std::string>(c->second);
    }
    return std::nullopt;
  };
  auto either = [](std::optional<std::string> a, const std::optional<std::string>& b) {
    return a && !a->empty() ? a : b;
  };
  LinkPreviewInfo info;
  info.url = url;
  auto title = either(meta("og:title", "property"), meta("og:title", "name"));
  info.title = title && !title->empty() ? *title : titleText;
  auto description =
      either(either(meta("description", "name"), meta("Description", "name")), meta("og:description", "property"));
  if (description && !description->empty()) info.description = description;

  // og:image (property, else name), then link[rel=image_src], then every <img src>
  for (const char* attr : {"property", "name"}) {
    for (const Tag& t : tags) {
      if (t.name != "meta") continue;
      auto a = t.attrs.find(attr);
      auto c = t.attrs.find("content");
      if (a != t.attrs.end() && a->second == "og:image" && c != t.attrs.end() && !c->second.empty())
        info.images.push_back(resolveUrl(c->second, url));
    }
    if (!info.images.empty()) break;
  }
  if (info.images.empty()) {
    for (const Tag& t : tags) {
      auto rel = t.attrs.find("rel");
      auto href = t.attrs.find("href");
      if (t.name == "link" && rel != t.attrs.end() && rel->second == "image_src" && href != t.attrs.end() &&
          !href->second.empty()) {
        info.images.push_back(resolveUrl(href->second, url));
        break;
      }
    }
  }
  if (info.images.empty()) {
    std::set<std::string> seen;
    for (const Tag& t : tags) {
      auto src = t.attrs.find("src");
      if (t.name == "img" && src != t.attrs.end() && !src->second.empty() && seen.insert(src->second).second)
        info.images.push_back(resolveUrl(src->second, url));
    }
  }
  return info;
}

bool isValidPreviewUrl(const std::string& url, bool allowPrivateHosts) {
  static const std::regex scheme("^(?:https?|ftp)://", std::regex::icase);
  if (!std::regex_search(url, scheme)) return false;
  if (url.find_first_of(" \t\n") != std::string::npos) return false;
  const std::string host = hostOf(url);
  if (host.empty()) return false;
  if (allowPrivateHosts) return true;
  static const std::regex blockedName(R"((^|\.)(internal|local)$|(^|\.)(nip|sslip)\.io$|^localhost$)");
  if (std::regex_search(host, blockedName)) return false;
  static const std::regex ipv4(R"(^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$)");
  std::smatch m;
  if (std::regex_match(host, m, ipv4)) {
    int o[4];
    for (int i = 0; i < 4; ++i) {
      o[i] = static_cast<int>(parseInt(m[i + 1].str()).value_or(256));  // up to 3 digits (regex)
      if (o[i] > 255) return false;
    }
    if (o[0] == 0 || o[0] == 10 || o[0] == 127 || o[0] >= 224 || (o[0] == 169 && o[1] == 254) ||
        (o[0] == 172 && o[1] >= 16 && o[1] <= 31) || (o[0] == 192 && o[1] == 168) ||
        (o[0] == 100 && o[1] >= 64 && o[1] <= 127) || o[3] == 0 || o[3] == 255)
      return false;
    return true;
  }
  if (host.find(':') != std::string::npos) return false;  // IP literals other than public IPv4
  static const std::regex tld(R"(\.[^\d.]{2,}\.?$)");
  return std::regex_search(host, tld);
}

std::optional<UrlInfo> getUrlInfo(const std::string& text, const UrlInfoOptions& opts) {
  std::string previewLink = text;
  if (previewLink.rfind("https://", 0) != 0 && previewLink.rfind("http://", 0) != 0)
    previewLink = "https://" + previewLink;
  if (!isValidPreviewUrl(previewLink, opts.allowPrivateHosts)) return std::nullopt;  // "did not receive a valid url"

  HttpOptions http;
  http.tlsCaFile = opts.tlsCaFile;
  http.proxy = opts.proxy;
  http.addressCache = opts.addressCache;
  http.ipFamily = opts.ipFamily.value_or(net::IpFamily::Any);
  http.headers = opts.headers;
  http.timeoutSecs = std::max(1, (opts.timeoutMs + 999) / 1000);
  http.followRedirects = false;  // followed here, to know the final URL
  std::string url = previewLink;
  HttpResult r;
  for (int hop = 0;; ++hop) {
    r = httpRequest("GET", url, "", http);
    if (r.status == 0) throw WaError("link preview fetch failed: " + r.error, 408);
    if (r.status < 300 || r.status >= 400 || hop >= 10) break;
    const auto loc = r.headers.find("Location");
    if (loc == r.headers.end()) break;
    url = resolveUrl(loc->second, url);
    if (!isValidPreviewUrl(url, opts.allowPrivateHosts)) throw WaError("link preview redirected to a blocked URL", 400);
  }
  const auto ct = r.headers.find("Content-Type");
  const std::string contentType = ct == r.headers.end() ? "" : lower(ct->second);
  if (!contentType.empty() && contentType.rfind("text/", 0) != 0) return std::nullopt;  // images, audio, ...: no title

  const LinkPreviewInfo info = parseLinkPreviewHtml(r.body, url);
  if (info.title.empty()) return std::nullopt;
  UrlInfo out;
  out.canonicalUrl = info.url;
  out.matchedText = text;
  out.title = info.title;
  out.description = info.description.value_or("");
  if (!info.images.empty()) out.originalThumbnailUrl = info.images[0];

  if (!out.originalThumbnailUrl.empty()) {
    if (opts.uploadImage) {
      MediaMessageInput img;
      img.media = MediaInput::fromUrl(out.originalThumbnailUrl);
      MessageGenerationOptions gen;
      gen.upload = opts.uploadImage;
      gen.tlsCaFile = opts.tlsCaFile;
      gen.proxy = opts.proxy;
      gen.httpHeaders = opts.headers;
      gen.mediaTypeOverride = "thumbnail-link";
      const proto::Message m = prepareWAMessageMedia(img, "image", gen);
      if (m.imagemessage().has_jpegthumbnail())
        out.jpegThumbnail = Bytes(m.imagemessage().jpegthumbnail().begin(), m.imagemessage().jpegthumbnail().end());
      out.highQualityThumbnail = m.imagemessage();
    } else {
      try {
        HttpOptions imgHttp = http;
        imgHttp.followRedirects = true;
        const HttpResult ir = httpRequest("GET", out.originalThumbnailUrl, "", imgHttp);
        if (ir.status >= 200 && ir.status < 300)
          out.jpegThumbnail = extractImageThumb(Bytes(ir.body.begin(), ir.body.end()), opts.thumbnailWidth).jpeg;
      } catch (const std::exception& e) {
        log::debug(std::string("error in generating thumbnail: ") + e.what());
      }
    }
  }
  return out;
}

}  // namespace wa::utils
