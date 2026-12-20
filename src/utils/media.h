#pragma once
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <string>

#include "wa_proto.h"
#include "binary/node.h"
#include "common.h"
#include "crypto/cipher.h"
#include "types/message.h"
#include "utils/http.h"

// Port of Baileys/src/Utils/messages-media.ts: media keys, encryption for
// upload, download + decryption, media re-upload (retry) requests.
namespace wa::utils {

inline constexpr const char* kDefaultMediaHost = "mmg.whatsapp.net";
inline constexpr const char* kDefaultOrigin = "https://web.whatsapp.com";

// MediaType: "image", "video", "audio", "document", "sticker", "ptt", "gif",
// "ptv", "thumbnail-*", "md-msg-hist", "md-app-state", ...
using MediaType = std::string;

// "WhatsApp <Image|Video|...> Keys" (MEDIA_HKDF_KEY_MAPPING)
[[nodiscard]] std::string hkdfInfoKey(const MediaType& type);
// Upload path for a media type (MEDIA_PATH_MAP), "" if not uploadable.
[[nodiscard]] std::string mediaPath(const MediaType& type);

struct MediaKeys {
  Bytes iv;         // 16
  Bytes cipherKey;  // 32
  Bytes macKey;     // 32
};
// getMediaKeys: HKDF(mediaKey, 112, info = hkdfInfoKey(type)).
[[nodiscard]] MediaKeys getMediaKeys(const Bytes& mediaKey, const MediaType& type);

// Where media comes from (WAMediaUpload): bytes, a local file or a URL.
struct MediaInput {
  Bytes data;
  std::string filePath;
  std::string url;

  static MediaInput fromBytes(Bytes b) {
    MediaInput m;
    m.data = std::move(b);
    return m;
  }
  static MediaInput fromFile(std::string path) {
    MediaInput m;
    m.filePath = std::move(path);
    return m;
  }
  static MediaInput fromUrl(std::string u) {
    MediaInput m;
    m.url = std::move(u);
    return m;
  }
};

// Reads the whole input (fetching URLs over HTTP(S) with `http`).
[[nodiscard]] Bytes readMediaInput(const MediaInput& input, const HttpOptions& http);
[[nodiscard]] Bytes readMediaInput(const MediaInput& input, const std::string& tlsCaFile = "");

struct EncryptedMedia {
  Bytes mediaKey;
  Bytes encrypted;  // AES-256-CBC(ciphertext) || mac(10)
  Bytes mac;
  Bytes fileSha256;
  Bytes fileEncSha256;
  uint64_t fileLength = 0;
};
// encryptedStream: encrypts `plain` for `type` with a fresh media key (or
// the given one).
[[nodiscard]] EncryptedMedia encryptMedia(const Bytes& plain, const MediaType& type,
                                          std::optional<Bytes> mediaKey = std::nullopt);

// Streaming decryption of a downloaded media file (what
// downloadEncryptedContent does), with optional byte range. When the whole
// file is fed, finish() verifies the trailing 10-byte MAC (Baileys skips
// that check; a mismatch here throws).
class MediaDecryptor {
 public:
  using Sink = std::function<void(const uint8_t* data, size_t len)>;
  // startByte/endByte: plaintext range (endByte exclusive); 0 = open.
  MediaDecryptor(const MediaKeys& keys, Sink sink, uint64_t startByte = 0, uint64_t endByte = 0);
  ~MediaDecryptor();
  MediaDecryptor(const MediaDecryptor&) = delete;
  MediaDecryptor& operator=(const MediaDecryptor&) = delete;
  // The HTTP Range header to request for the configured range ("" = none).
  std::string rangeHeader() const;
  void update(std::span<const uint8_t> chunk);
  void finish();

 private:
  void push(const Bytes& plain);
  MediaKeys keys_;
  Sink sink_;
  uint64_t startByte_, endByte_;
  uint64_t startChunk_ = 0, bytesFetched_ = 0;
  bool firstBlockIsIV_ = false;
  bool ranged_ = false;
  Bytes remaining_;
  std::unique_ptr<crypto::AesCbcStream> aes_;
  std::unique_ptr<crypto::Sha256Stream> hmac_;
  Bytes tail_;  // last 10 bytes seen (the MAC on full downloads)
};

// Downloadable media fields of a message (DownloadableMessage).
struct DownloadableMessage {
  Bytes mediaKey;
  std::string directPath;
  std::string url;
};

struct MediaDownloadOptions {
  uint64_t startByte = 0;
  uint64_t endByte = 0;
  std::string host;              // media host override
  std::string scheme = "https";  // tests serve media over plain http
  std::string tlsCaFile;
  std::string proxy;  // Config::fetchAgent
  // How to reach the host: as Config::addressCache / Config::ipFamily, which the socket fills in
  // when unset; outside a socket unset is the process's cache and either IP version.
  std::shared_ptr<CacheStore<std::string>> addressCache;
  std::optional<net::IpFamily> ipFamily;
  int timeoutSecs = 60;
  std::map<std::string, std::string> headers;
  // Encrypted bytes received so far, as they arrive (the sink's plaintext
  // lags up to 64 KiB behind): for progress.
  std::function<void(uint64_t received)> onReceived;
};

// Where to download from: a url on the media host as it is (Baileys'
// isValidMediaUrl: "/o1/..." links whose directPath lacks the "/o1"), else
// the directPath on opts.host (default: the url's host).
[[nodiscard]] std::string mediaDownloadUrl(const DownloadableMessage& media, const MediaDownloadOptions& opts);

[[nodiscard]] std::string getUrlFromDirectPath(const std::string& directPath,
                                               const std::string& host = kDefaultMediaHost,
                                               const std::string& scheme = "https");

// downloadContentFromMessage: fetches + decrypts, streaming plaintext into
// `sink`. Throws WaError with the HTTP status and, in `data`, the link it
// requested (see mediaReuploadRequired). Nothing reaches the sink for a
// failed request; a failure after 64 KiB of output (connection drop, bad MAC)
// means discarding what it received.
void downloadContentFromMessage(const DownloadableMessage& media, const MediaType& type,
                                const MediaDecryptor::Sink& sink, const MediaDownloadOptions& opts = {});
[[nodiscard]] Bytes downloadContentFromMessage(const DownloadableMessage& media, const MediaType& type,
                                               const MediaDownloadOptions& opts = {});

// The media content of a message (image/video/audio/document/sticker/ptv,
// unwrapping ephemeral/view-once/...), its field name and media type.
struct MediaContent {
  std::shared_ptr<const proto::Message> holder;        // keeps `message` alive
  const google::protobuf::Message* message = nullptr;  // e.g. Message_ImageMessage
  std::string contentType;                             // "imageMessage"
  MediaType mediaType;                                 // "image"
  DownloadableMessage downloadable;
};
[[nodiscard]] std::optional<MediaContent> getMediaContent(const proto::Message& message);
// assertMediaContent: as above, throws WaError(400) when there is no media.
[[nodiscard]] MediaContent assertMediaContent(const proto::Message& message);

// Old media: the CDN drops files after a while, and the phone that has the
// message can upload it again (the socket's updateMediaMessage).
// The expiry of a media link: its `oe` query parameter, hex unix seconds.
// nullopt when missing, repeated or not plain hex.
[[nodiscard]] std::optional<int64_t> mediaUrlExpiry(const std::string& url);
// Whether a failed download (`status`, `failedUrl` = the link requested)
// means the file is gone and a re-upload should be requested: 404 or 410,
// or 403 on a link whose `oe` has passed, which is what the CDN answers for
// old media (WhiskeySockets/Baileys#2835).
[[nodiscard]] bool mediaReuploadRequired(int status, const std::string& failedUrl, int64_t nowSeconds);

// downloadMediaMessage without re-upload handling (see the socket's
// downloadMediaMessage for the automatic re-upload on 404/410).
[[nodiscard]] Bytes downloadMediaMessage(const WAMessage& message, const MediaDownloadOptions& opts = {});

[[nodiscard]] std::string extensionForMediaMessage(const proto::Message& message);
// base64 of the media's fileSha256 (a message's media id), "" if none.
[[nodiscard]] std::string mediaMessageSHA256B64(const proto::Message& message);
// URL-safe base64 without padding (upload path token).
[[nodiscard]] std::string encodeBase64EncodedStringForUpload(const std::string& b64);

// ---- media re-upload (retry) ----
[[nodiscard]] Bytes getMediaRetryKey(const Bytes& mediaKey);
// <receipt type="server-error"> asking the phone to re-upload the media.
[[nodiscard]] binary::BinaryNode encryptMediaRetryRequest(const WAMessageKey& key, const Bytes& mediaKey,
                                                          const std::string& meId);
struct MediaRetryUpdate {
  WAMessageKey key;
  std::optional<Bytes> ciphertext, iv;
  std::optional<std::string> error;
  int errorCode = 0;  // HTTP-like status for errors
};
[[nodiscard]] MediaRetryUpdate decodeMediaRetryNode(const binary::BinaryNode& node);
[[nodiscard]] proto::MediaRetryNotification decryptMediaRetryData(const Bytes& ciphertext, const Bytes& iv,
                                                                  const Bytes& mediaKey, const std::string& msgId);
[[nodiscard]] int getStatusCodeForMediaRetry(int resultType);  // 0 when unknown

}  // namespace wa::utils
