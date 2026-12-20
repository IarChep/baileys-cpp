#include "utils/media.h"

#include <algorithm>
#include <fstream>

#include "binary/jid.h"
#include "binary/node_utils.h"
#include "common.h"
#include "utils/generics.h"
#include "utils/http.h"
#include "wa_error.h"

namespace wa::utils {

using binary::BinaryNode;
using binary::node;
using google::protobuf::FieldDescriptor;

namespace {
constexpr size_t kAesChunkSize = 16;
constexpr size_t kMacLength = 10;

uint64_t toSmallestChunkSize(uint64_t n) { return n / kAesChunkSize * kAesChunkSize; }
Bytes toBytes(const std::string& s) { return Bytes(s.begin(), s.end()); }

const std::map<std::string, std::string>& hkdfMapping() {
  static const std::map<std::string, std::string> m = {
      {"audio", "Audio"},
      {"document", "Document"},
      {"gif", "Video"},
      {"image", "Image"},
      {"ppic", ""},
      {"product", "Image"},
      {"ptt", "Audio"},
      {"sticker", "Image"},
      {"video", "Video"},
      {"thumbnail-document", "Document Thumbnail"},
      {"thumbnail-image", "Image Thumbnail"},
      {"thumbnail-video", "Video Thumbnail"},
      {"thumbnail-link", "Link Thumbnail"},
      {"md-msg-hist", "History"},
      {"md-app-state", "App State"},
      {"product-catalog-image", ""},
      {"payment-bg-image", "Payment Background"},
      {"ptv", "Video"},
      {"biz-cover-photo", "Image"},
  };
  return m;
}

std::string stringField(const google::protobuf::Message& m, const char* name) {
  const FieldDescriptor* f = m.GetDescriptor()->FindFieldByName(name);
  if (!f || f->cpp_type() != FieldDescriptor::CPPTYPE_STRING || f->is_repeated()) return "";
  return m.GetReflection()->GetString(m, f);
}
bool hasFieldNamed(const google::protobuf::Message& m, const char* name) {
  return m.GetDescriptor()->FindFieldByName(name) != nullptr;
}
}  // namespace

std::string hkdfInfoKey(const MediaType& type) {
  auto it = hkdfMapping().find(type);
  if (it == hkdfMapping().end()) throw WaError("unknown media type: " + type, 400);
  return "WhatsApp " + it->second + " Keys";
}

std::string mediaPath(const MediaType& type) {
  static const std::map<std::string, std::string> m = {
      {"image", "/mms/image"},
      {"video", "/mms/video"},
      {"document", "/mms/document"},
      {"audio", "/mms/audio"},
      {"sticker", "/mms/image"},
      {"thumbnail-link", "/mms/image"},
      {"product-catalog-image", "/product/image"},
      {"md-app-state", ""},
      {"md-msg-hist", "/mms/md-app-state"},
      {"biz-cover-photo", "/pps/biz-cover-photo"},
  };
  auto it = m.find(type);
  return it == m.end() ? "" : it->second;
}

MediaKeys getMediaKeys(const Bytes& mediaKey, const MediaType& type) {
  if (mediaKey.empty()) throw WaError("Cannot derive from empty media key");
  const std::string info = hkdfInfoKey(type);
  const Bytes expanded = crypto::hkdf(mediaKey, 112, {}, toBytes(info));
  return {Bytes(expanded.begin(), expanded.begin() + 16), Bytes(expanded.begin() + 16, expanded.begin() + 48),
          Bytes(expanded.begin() + 48, expanded.begin() + 80)};
}

Bytes readMediaInput(const MediaInput& input, const std::string& tlsCaFile) {
  HttpOptions http;
  http.tlsCaFile = tlsCaFile;
  return readMediaInput(input, http);
}

Bytes readMediaInput(const MediaInput& input, const HttpOptions& http) {
  if (!input.filePath.empty()) {
    std::ifstream f(input.filePath, std::ios::binary);
    if (!f) throw WaError("cannot read media file: " + input.filePath, 400);
    return Bytes(std::istreambuf_iterator<char>(f), {});
  }
  if (!input.url.empty()) {
    const HttpResult r = httpRequest("GET", input.url, "", http);
    if (r.status < 200 || r.status >= 300)
      throw WaError("failed to fetch media from " + input.url + ": " +
                        (r.error.empty() ? "HTTP " + std::to_string(r.status) : r.error),
                    r.status ? r.status : 500);
    return toBytes(r.body);
  }
  return input.data;
}

EncryptedMedia encryptMedia(const Bytes& plain, const MediaType& type, std::optional<Bytes> mediaKey) {
  EncryptedMedia out;
  out.mediaKey = mediaKey ? *mediaKey : crypto::randomBytes(32);
  const MediaKeys keys = getMediaKeys(out.mediaKey, type);
  // One pass in cache-sized pieces: AES and the three hashes (plain,
  // ciphertext MAC, ciphertext + MAC) see each piece while it is hot.
  crypto::AesCbcStream aes(keys.cipherKey, keys.iv, true);
  crypto::Sha256Stream plainSha, encSha, hmac(&keys.macKey);
  hmac.update(keys.iv);
  out.encrypted.reserve(plain.size() + 16 + kMacLength);
  auto emit = [&](const Bytes& ct) {
    hmac.update(ct);
    encSha.update(ct);
    out.encrypted.insert(out.encrypted.end(), ct.begin(), ct.end());
  };
  constexpr size_t kPiece = 64 * 1024;
  for (size_t off = 0; off < plain.size(); off += kPiece) {
    const std::span<const uint8_t> piece(plain.data() + off, std::min(kPiece, plain.size() - off));
    plainSha.update(piece);
    emit(aes.update(piece));
  }
  emit(aes.finish());
  const Bytes mac = hmac.digest();
  out.mac = Bytes(mac.begin(), mac.begin() + kMacLength);
  out.encrypted.insert(out.encrypted.end(), out.mac.begin(), out.mac.end());
  encSha.update(out.mac);
  out.fileSha256 = plainSha.digest();
  out.fileEncSha256 = encSha.digest();
  out.fileLength = plain.size();
  return out;
}

// ------------------------------------------------------------ download

MediaDecryptor::MediaDecryptor(const MediaKeys& keys, Sink sink, uint64_t startByte, uint64_t endByte)
    : keys_(keys), sink_(std::move(sink)), startByte_(startByte), endByte_(endByte) {
  ranged_ = startByte_ || endByte_;
  if (startByte_) {
    const uint64_t chunk = toSmallestChunkSize(startByte_);
    if (chunk) {
      startChunk_ = chunk - kAesChunkSize;
      bytesFetched_ = chunk;
      firstBlockIsIV_ = true;
    }
  }
  if (!ranged_) {
    hmac_ = std::make_unique<crypto::Sha256Stream>(&keys_.macKey);
    hmac_->update(keys_.iv);
  }
}

MediaDecryptor::~MediaDecryptor() = default;

std::string MediaDecryptor::rangeHeader() const {
  const uint64_t endChunk = endByte_ ? toSmallestChunkSize(endByte_) + kAesChunkSize : 0;
  if (!startChunk_ && !endChunk) return "";
  return "bytes=" + std::to_string(startChunk_) + "-" + (endChunk ? std::to_string(endChunk) : "");
}

void MediaDecryptor::push(const Bytes& plain) {
  if (plain.empty()) return;
  if (!ranged_) {
    sink_(plain.data(), plain.size());
    return;
  }
  const uint64_t len = plain.size();
  const uint64_t start = bytesFetched_ >= startByte_ ? 0 : std::min<uint64_t>(startByte_ - bytesFetched_, len);
  uint64_t end = len;
  if (endByte_ && bytesFetched_ + len >= endByte_) end = endByte_ > bytesFetched_ ? endByte_ - bytesFetched_ : 0;
  if (end > start) sink_(plain.data() + start, end - start);
  bytesFetched_ += len;
}

void MediaDecryptor::update(std::span<const uint8_t> chunk) {
  Bytes data = std::move(remaining_);
  data.insert(data.end(), chunk.begin(), chunk.end());
  const size_t decryptLength = toSmallestChunkSize(data.size());
  remaining_.assign(data.begin() + decryptLength, data.end());
  data.resize(decryptLength);
  if (data.empty()) return;
  if (!aes_) {
    Bytes iv = keys_.iv;
    if (firstBlockIsIV_) {
      iv.assign(data.begin(), data.begin() + kAesChunkSize);
      data.erase(data.begin(), data.begin() + kAesChunkSize);
    }
    // a ranged download that stops before EOF has no padding to strip
    aes_ = std::make_unique<crypto::AesCbcStream>(keys_.cipherKey, iv, false, endByte_ == 0);
  }
  if (hmac_) hmac_->update(data);
  push(aes_->update(data));
}

void MediaDecryptor::finish() {
  if (!aes_) throw WaError("media download returned no data", 404);
  if (hmac_) {
    // the file is ciphertext || mac(10): the MAC is what is left over
    if (remaining_.size() != kMacLength) throw WaError("invalid media file: bad length", 500);
    const Bytes mac = hmac_->digest();
    if (!crypto::constantTimeEqual(Bytes(mac.begin(), mac.begin() + kMacLength), remaining_))
      throw WaError("media MAC mismatch", 500);
  }
  push(aes_->finish());
}

std::string getUrlFromDirectPath(const std::string& directPath, const std::string& host, const std::string& scheme) {
  return scheme + "://" + (host.empty() ? kDefaultMediaHost : host) + directPath;
}

namespace {
std::string hostOfUrl(const std::string& url) {
  const auto p = url.find("://");
  if (p == std::string::npos) return "";
  const auto start = p + 3;
  const auto end = url.find('/', start);
  return url.substr(start, end == std::string::npos ? std::string::npos : end - start);
}
}  // namespace

std::string mediaDownloadUrl(const DownloadableMessage& media, const MediaDownloadOptions& opts) {
  const bool onMediaHost = opts.host.empty() && media.url.rfind("https://" + std::string(kDefaultMediaHost) + "/", 0) == 0;
  if (onMediaHost || media.directPath.empty()) return media.url;
  const std::string host = !opts.host.empty() ? opts.host : hostOfUrl(media.url);
  return getUrlFromDirectPath(media.directPath, host, opts.scheme);
}

void downloadContentFromMessage(const DownloadableMessage& media, const MediaType& type,
                                const MediaDecryptor::Sink& sink, const MediaDownloadOptions& opts) {
  const std::string url = mediaDownloadUrl(media, opts);
  if (url.empty()) throw WaError("No valid media URL or directPath present in message", 400);

  // IXWebSocket streams the body before the status is known, so an error
  // page also goes through the decryptor. Hold back the first 64 KiB of
  // plaintext until the response is known to be good: a failed request then
  // never reaches the sink (error bodies are far smaller than that).
  constexpr size_t kHoldBack = 64 * 1024;
  Bytes held;
  bool flushed = false;
  auto gated = [&](const uint8_t* d, size_t n) {
    if (flushed) return sink(d, n);
    held.insert(held.end(), d, d + n);
    if (held.size() >= kHoldBack) {
      flushed = true;
      sink(held.data(), held.size());
      held.clear();
    }
  };
  MediaDecryptor dec(getMediaKeys(media.mediaKey, type), gated, opts.startByte, opts.endByte);
  HttpOptions http;
  http.keepAlive = true;  // media hosts serve many downloads: one TLS handshake
  http.tlsCaFile = opts.tlsCaFile;
  http.proxy = opts.proxy;
  http.addressCache = opts.addressCache;
  http.ipFamily = opts.ipFamily.value_or(net::IpFamily::Any);
  http.timeoutSecs = opts.timeoutSecs;
  http.headers = opts.headers;
  http.headers["Origin"] = kDefaultOrigin;
  if (const std::string range = dec.rangeHeader(); !range.empty()) http.headers["Range"] = range;

  bool decrypting = true;
  std::exception_ptr failure;
  uint64_t received = 0;
  const HttpResult r = httpRequest("GET", url, "", http, [&](const std::string& chunk) {
    received += chunk.size();
    if (opts.onReceived) opts.onReceived(received);
    if (!decrypting) return;
    try {
      dec.update({reinterpret_cast<const uint8_t*>(chunk.data()), chunk.size()});
    } catch (...) {
      failure = std::current_exception();
      decrypting = false;
    }
  });
  // A body cut short (timeout, dropped connection) keeps the 2xx status: its error wins over the MAC check.
  if (r.status < 200 || r.status >= 300 || !r.error.empty())
    throw WaError("failed to download media: " + (r.error.empty() ? "HTTP " + std::to_string(r.status) : r.error),
                  r.status >= 200 && r.status < 300 ? 500 : (r.status ? r.status : 500), url);
  if (failure) std::rethrow_exception(failure);
  dec.finish();
  if (!held.empty()) sink(held.data(), held.size());
}

namespace {
int hexDigit(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}
// application/x-www-form-urlencoded, as URLSearchParams reads a query
std::optional<std::string> percentDecode(std::string_view in) {
  std::string out;
  for (size_t i = 0; i < in.size(); ++i) {
    if (in[i] != '%') {
      out += in[i] == '+' ? ' ' : in[i];
      continue;
    }
    if (i + 2 >= in.size()) return std::nullopt;
    const int hi = hexDigit(in[i + 1]), lo = hexDigit(in[i + 2]);
    if (hi < 0 || lo < 0) return std::nullopt;
    out += static_cast<char>(hi * 16 + lo);
    i += 2;
  }
  return out;
}
}  // namespace

std::optional<int64_t> mediaUrlExpiry(const std::string& url) {
  const size_t q = url.find('?');
  if (q == std::string::npos) return std::nullopt;
  const size_t hash = url.find('#', q);
  const std::string_view query = std::string_view(url).substr(q + 1, hash == std::string::npos ? hash : hash - q - 1);
  std::optional<std::string> value;
  size_t start = 0;
  while (start <= query.size()) {
    const size_t amp = std::min(query.find('&', start), query.size());
    const std::string_view pair = query.substr(start, amp - start);
    const size_t eq = pair.find('=');
    const auto name = percentDecode(pair.substr(0, eq));
    if (name && *name == "oe") {
      if (value || eq == std::string_view::npos) return std::nullopt;  // repeated or valueless
      value = percentDecode(pair.substr(eq + 1));
      if (!value) return std::nullopt;
    }
    start = amp + 1;
  }
  // plain hex only (no sign, prefix or spaces), small enough for int64
  if (!value || value->empty() || value->size() > 15) return std::nullopt;
  int64_t seconds = 0;
  for (char c : *value) {
    const int d = hexDigit(c);
    if (d < 0) return std::nullopt;
    seconds = seconds * 16 + d;
  }
  return seconds;
}

bool mediaReuploadRequired(int status, const std::string& failedUrl, int64_t nowSeconds) {
  if (status == 404 || status == 410) return true;
  if (status != 403) return false;
  const auto expiry = mediaUrlExpiry(failedUrl);
  return expiry && *expiry < nowSeconds;
}

Bytes downloadContentFromMessage(const DownloadableMessage& media, const MediaType& type,
                                 const MediaDownloadOptions& opts) {
  Bytes out;
  downloadContentFromMessage(media, type, [&](const uint8_t* d, size_t n) { out.insert(out.end(), d, d + n); }, opts);
  return out;
}

// ------------------------------------------------------------ message helpers

namespace {
// messages.ts extractMessageContent (normalize + unwrap button/template media)
const proto::Message* extractMessageContent(const proto::Message& message, proto::Message& storage) {
  const proto::Message* c = normalizeMessageContent(&message);
  if (!c) return nullptr;
  auto fromTemplate = [&](const auto& t) -> const proto::Message* {
    storage.Clear();
    if (t.has_imagemessage()) *storage.mutable_imagemessage() = t.imagemessage();
    else if (t.has_documentmessage()) *storage.mutable_documentmessage() = t.documentmessage();
    else if (t.has_videomessage()) *storage.mutable_videomessage() = t.videomessage();
    else if (t.has_locationmessage()) *storage.mutable_locationmessage() = t.locationmessage();
    return &storage;
  };
  if (c->has_buttonsmessage()) return fromTemplate(c->buttonsmessage());
  if (c->has_templatemessage()) {
    const auto& t = c->templatemessage();
    if (t.has_hydratedfourrowtemplate()) return fromTemplate(t.hydratedfourrowtemplate());
    if (t.has_hydratedtemplate()) return fromTemplate(t.hydratedtemplate());
    if (t.has_fourrowtemplate()) return fromTemplate(t.fourrowtemplate());
  }
  return c;
}
}  // namespace

std::optional<MediaContent> getMediaContent(const proto::Message& message) {
  auto holder = std::make_shared<proto::Message>();
  proto::Message storage;
  const proto::Message* extracted = extractMessageContent(message, storage);
  if (!extracted) return std::nullopt;
  *holder = *extracted;
  const proto::Message* content = holder.get();
  if (!content) return std::nullopt;
  const std::string type = getContentType(content);
  if (type.empty()) return std::nullopt;
  const google::protobuf::Descriptor* d = content->GetDescriptor();
  const FieldDescriptor* f = nullptr;
  for (int i = 0; i < d->field_count(); i++)
    if (d->field(i)->json_name() == type) f = d->field(i);
  if (!f || f->cpp_type() != FieldDescriptor::CPPTYPE_MESSAGE) return std::nullopt;
  const google::protobuf::Message& media = content->GetReflection()->GetMessage(*content, f);
  const bool hasUrl = hasFieldNamed(media, "url");
  if (!hasUrl && !hasFieldNamed(media, "thumbnailDirectPath")) return std::nullopt;

  MediaContent out;
  out.holder = holder;
  out.message = &media;
  out.contentType = type;
  out.mediaType = type.substr(0, type.size() - std::string("Message").size());  // 'imageMessage' -> 'image'
  const std::string key = stringField(media, "mediaKey");
  out.downloadable.mediaKey = toBytes(key);
  if (!hasUrl) {  // link preview with an uploaded high-quality thumbnail
    out.downloadable.directPath = stringField(media, "thumbnailDirectPath");
    out.mediaType = "thumbnail-link";
  } else {
    out.downloadable.directPath = stringField(media, "directPath");
    out.downloadable.url = stringField(media, "url");
  }
  return out;
}

MediaContent assertMediaContent(const proto::Message& message) {
  auto m = getMediaContent(message);
  if (!m) throw WaError("given message is not a media message", 400);
  return *m;
}

Bytes downloadMediaMessage(const WAMessage& message, const MediaDownloadOptions& opts) {
  if (!message.hasMessage()) throw WaError("No message present", 400);
  const MediaContent media = assertMediaContent(message.message());
  return downloadContentFromMessage(media.downloadable, media.mediaType, opts);
}

std::string extensionForMediaMessage(const proto::Message& message) {
  const std::string type = getContentType(&message);
  if (type == "locationMessage" || type == "liveLocationMessage" || type == "productMessage") return ".jpeg";
  auto media = getMediaContent(message);
  if (!media) return "";
  std::string mimetype = stringField(*media->message, "mimetype");
  mimetype = mimetype.substr(0, mimetype.find(';'));
  const auto slash = mimetype.find('/');
  return slash == std::string::npos ? "" : mimetype.substr(slash + 1);
}

std::string mediaMessageSHA256B64(const proto::Message& message) {
  auto media = getMediaContent(message);
  if (!media) return "";
  const std::string sha = stringField(*media->message, "fileSha256");
  return sha.empty() ? "" : base64Encode(toBytes(sha));
}

std::string encodeBase64EncodedStringForUpload(const std::string& b64) {
  std::string out;
  for (char c : b64) {
    if (c == '+') out += '-';
    else if (c == '/') out += '_';
    else if (c != '=') out += c;
  }
  return out;
}

// ------------------------------------------------------------ media retry

Bytes getMediaRetryKey(const Bytes& mediaKey) {
  const std::string info = "WhatsApp Media Retry Notification";
  return crypto::hkdf(mediaKey, 32, {}, toBytes(info));
}

BinaryNode encryptMediaRetryRequest(const WAMessageKey& key, const Bytes& mediaKey, const std::string& meId) {
  proto::ServerErrorReceipt recp;
  recp.set_stanzaid(key.id);
  const Bytes iv = crypto::randomBytes(12);
  const Bytes ciphertext =
      crypto::aesGcmEncrypt(toBytes(recp.SerializeAsString()), getMediaRetryKey(mediaKey), iv, toBytes(key.id));
  BinaryNode rmr = node("rmr", {{"jid", key.remoteJid}, {"from_me", key.fromMe ? "true" : "false"}});
  if (!key.participant.empty()) rmr.attrs["participant"] = key.participant;
  return node("receipt", {{"id", key.id}, {"to", binary::jidNormalizedUser(meId)}, {"type", "server-error"}},
              std::vector<BinaryNode>{
                  // WA Web sends this even though the phone answers without it
                  node("encrypt", {}, std::vector<BinaryNode>{node("enc_p", {}, ciphertext), node("enc_iv", {}, iv)}),
                  std::move(rmr)});
}

int getStatusCodeForMediaRetry(int resultType) {
  switch (resultType) {
    case proto::MediaRetryNotification_ResultType_SUCCESS: return 200;
    case proto::MediaRetryNotification_ResultType_DECRYPTION_ERROR: return 412;
    case proto::MediaRetryNotification_ResultType_NOT_FOUND: return 404;
    case proto::MediaRetryNotification_ResultType_GENERAL_ERROR: return 418;
    default: return 0;
  }
}

MediaRetryUpdate decodeMediaRetryNode(const BinaryNode& n) {
  MediaRetryUpdate ev;
  const BinaryNode* rmr = binary::getChild(n, "rmr");
  ev.key.id = binary::attrOr(n, "id");
  if (rmr) {
    ev.key.remoteJid = binary::attrOr(*rmr, "jid");
    ev.key.fromMe = binary::attrOr(*rmr, "from_me") == "true";
    ev.key.participant = binary::attrOr(*rmr, "participant");
  }
  if (const BinaryNode* err = binary::getChild(n, "error")) {
    const int code = static_cast<int>(parseInt(binary::attrOr(*err, "code", "0")).value_or(0));
    ev.error = "Failed to re-upload media (" + std::to_string(code) + ")";
    ev.errorCode = getStatusCodeForMediaRetry(code);
  } else {
    const BinaryNode* enc = binary::getChild(n, "encrypt");
    auto ciphertext = enc ? binary::getChildBuffer(*enc, "enc_p") : std::nullopt;
    auto iv = enc ? binary::getChildBuffer(*enc, "enc_iv") : std::nullopt;
    if (ciphertext && iv) {
      ev.ciphertext = ciphertext;
      ev.iv = iv;
    } else {
      ev.error = "Failed to re-upload media (missing ciphertext)";
      ev.errorCode = 404;
    }
  }
  return ev;
}

proto::MediaRetryNotification decryptMediaRetryData(const Bytes& ciphertext, const Bytes& iv, const Bytes& mediaKey,
                                                    const std::string& msgId) {
  const Bytes plain = crypto::aesGcmDecrypt(ciphertext, getMediaRetryKey(mediaKey), iv, toBytes(msgId));
  proto::MediaRetryNotification out;
  if (!out.ParseFromArray(plain.data(), static_cast<int>(plain.size())))
    throw WaError("invalid media retry notification", 500);
  return out;
}

}  // namespace wa::utils
