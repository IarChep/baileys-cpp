#pragma once
#include <array>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>

#include "wa_proto.h"
#include "common.h"
#include "logger.h"
#include "net/net.h"
#include "signal/repository.h"
#include "types/contact.h"
#include "types/message.h"
#include "utils/cache_store.h"
#include "utils/video_thumbnail.h"
#include "voip/call.h"

namespace wa::utils {
class MediaCache;
}

namespace wa::auth {

// Bundled WA Web version (Baileys/src/Defaults/baileys-version.json). WhatsApp
// rejects stale clients (`<failure reason="405">`), so refresh it at
// startup from web.whatsapp.com/sw.js via fetchLatestWaWebVersion() (the examples do).
constexpr std::array<int, 3> kDefaultWaVersion{2, 3000, 1043857760};

// browser-utils.ts Browsers: [os, browser] presets (Baileys adds an OS
// version that nothing reads).
namespace Browsers {
inline std::array<std::string, 2> ubuntu(const std::string& browser) { return {"Ubuntu", browser}; }
inline std::array<std::string, 2> macOS(const std::string& browser) { return {"Mac OS", browser}; }
inline std::array<std::string, 2> baileys(const std::string& browser) { return {"Baileys", browser}; }
inline std::array<std::string, 2> windows(const std::string& browser) { return {"Windows", browser}; }
inline std::array<std::string, 2> android(const std::string& browser) { return {browser, "Android"}; }
// The OS this was built for.
inline std::array<std::string, 2> appropriate(const std::string& browser) {
#if defined(__APPLE__)
  return {"Mac OS", browser};
#elif defined(_WIN32)
  return {"Windows", browser};
#elif defined(__ANDROID__)
  return {"Android", browser};
#elif defined(__FreeBSD__)
  return {"FreeBSD", browser};
#elif defined(__OpenBSD__)
  return {"OpenBSD", browser};
#else
  return {"Ubuntu", browser};
#endif
}
}  // namespace Browsers

// Ported from Baileys SocketConfig.
struct Config {
  std::array<int, 3> version = kDefaultWaVersion;
  // [os, browser]; see Browsers below. An "Android" browser logs in as the
  // Android client (experimental in Baileys).
  std::array<std::string, 2> browser{"Ubuntu", "Chrome"};
  // Initial push name in the registration payload (Baileys: for mock servers).
  std::optional<std::string> pushName;
  bool syncFullHistory = false;
  std::string countryCode = "US";

  std::string waWebSocketUrl = "wss://web.whatsapp.com/ws/chat";
  // TLS trust anchors: PEM file path or PEM text; empty = probe the usual Linux
  // bundle paths; "NONE" = skip TLS verification (the Noise layer still pins
  // WhatsApp's certificate chain). Mobile apps should pass their own bundle.
  std::string tlsCaFile;
  // SocketConfig.agent: proxy for the WebSocket, as a URL (user:pass@ allowed):
  //   http://  https://   HTTP CONNECT tunnel (to the proxy in clear / over TLS)
  //   socks5://  socks5h://  socks4://  socks4a://   (h/a: the proxy resolves names)
  // Empty = direct connection.
  std::string agent;
  // IP versions for the WebSocket and every HTTP request: Any (both, raced Happy Eyeballs style),
  // V4 or V6 only - for the host, the proxy, and a SOCKS target resolved here (net::IpFamily).
  // Not in Baileys (Node's `family` option of its agents).
  net::IpFamily ipFamily = net::IpFamily::Any;
  // SocketConfig.fetchAgent: proxy for HTTP requests (media upload and
  // download, history/app-state blobs, link previews), same URL forms.
  std::string fetchAgent;
  // SocketConfig.options (fetch RequestInit): headers added to the WebSocket
  // handshake and to every HTTP request.
  struct FetchOptions {
    std::map<std::string, std::string> headers;
  } options;
  int connectTimeoutMs = 20'000;       // Noise handshake must finish within this
  int keepAliveIntervalMs = 30'000;    // ping cadence + dead-connection detection; 0: the app does both
  int defaultQueryTimeoutMs = 60'000;  // query() timeout
  int qrTimeoutMs = 0;                 // 0 = Baileys default: 60s first QR, 20s after

  // SocketConfig.transactionOpts: key-store commit retries.
  struct TransactionOpts {
    int maxCommitRetries = 10;
    int delayBetweenTriesMs = 3000;
  } transactionOpts;

  // Pinned root key of the Noise certificate chain. Unset = WA_CERT_DETAILS.PUBLIC_KEY.
  // Only the offline fake-server test overrides this.
  std::optional<Bytes> noiseCertRootKey;

  // ---- messages (SocketConfig) ----
  bool markOnlineOnConnect = true;  // send "available" presence on open
  bool fireInitQueries = true;      // props / blocklist / privacy on open
  bool emitOwnEvents = true;
  int retryRequestDelayMs = 250;  // pause between retry receipts
  int maxMsgRetryCount = 5;
  bool enableAutoSessionRecreation = true;
  bool enableRecentMessageCache = true;  // MessageRetryManager (resend on retry)
  // Stanzas from these JIDs are acked and dropped.
  std::function<bool(const std::string& jid)> shouldIgnoreJid;
  // Looks up a message you sent/stored (resends on retry, poll/event decryption).
  std::function<std::optional<proto::Message>(const WAMessageKey& key)> getMessage;
  // Transforms a message just before it is encrypted (recipient JIDs given).
  std::function<proto::Message(const proto::Message& msg, const std::vector<std::string>& jids)>
      patchMessageBeforeSending;
  // ---- chats / history (SocketConfig) ----
  // Whether to download + process a history sync chunk (default: all but FULL).
  std::function<bool(const proto::Message_HistorySyncNotification&)> shouldSyncHistoryMessage;
  struct AppStateMacVerification {
    bool patch = false;
    bool snapshot = false;
  } appStateMacVerification;

  // ---- media ----
  std::vector<std::string> customUploadHosts;  // tried before media_conn's hosts
  int mediaUploadTimeoutMs = 0;                // 0 = default (60s)
  // Scheme of media URLs built from hosts/direct paths. Only the offline
  // tests (plain-HTTP fake media server) change it.
  std::string mediaUrlScheme = "https";
  // SocketConfig.mediaCache: set (e.g. utils::makeMemoryMediaCache()) to
  // upload media sent from the same URL only once. Unset by default.
  std::shared_ptr<utils::MediaCache> mediaCache;
  // Makes thumbnails for videos sent without MediaMessageInput::jpegThumbnail
  // (Baileys runs ffmpeg). The default tries Media Foundation (Windows),
  // GStreamer (if built in) and the ffmpeg executable; plug in your own
  // utils::VideoThumbnailer for the platform's API, or nullptr for none.
  std::shared_ptr<utils::VideoThumbnailer> videoThumbnailer = utils::defaultVideoThumbnailer();
  // Link previews for outgoing texts with a URL (getUrlInfo). Off by default:
  // Baileys only builds them when the optional link-preview-js is installed.
  bool linkPreviews = false;
  bool generateHighQualityLinkPreview = false;  // also upload the full image
  int linkPreviewImageThumbnailWidth = 192;
  // Group metadata cache for sends (avoids a w:g2 query per group message).
  std::function<std::optional<GroupMetadata>(const std::string& jid)> cachedGroupMetadata;

  // ---- pluggable caches (SocketConfig) ----
  // Unset = in memory with Baileys' DEFAULT_CACHE_TTLS. Set your own
  // utils::CacheStore to share them between sockets or persist them.
  // "<message id>:<participant>" -> retry receipts sent for it (1 h)
  std::shared_ptr<utils::CacheStore<int>> msgRetryCounterCache;
  // user -> its devices, from USync (5 min)
  std::shared_ptr<utils::CacheStore<std::vector<JidWithDevice>>> userDevicesCache;
  // call id -> the offer, to complete later call updates (5 min)
  std::shared_ptr<utils::CacheStore<WACallEvent>> callOfferCache;
  // message id -> placeholder resend requested for it (1 h)
  std::shared_ptr<utils::CacheStore<std::optional<WAMessage>>> placeholderResendCache;
  // host -> the IP address it answered on last time, dialled before (and instead of) a DNS lookup
  // (net::AddressCache). Unset = net::defaultAddressCache(), the process's (6 h). Not in Baileys.
  std::shared_ptr<utils::CacheStore<std::string>> addressCache;

  // SocketConfig.makeSignalRepository: builds the socket's Signal layer.
  // Unset = signal::SignalRepository (the libsignal port). Return a subclass
  // to wrap or replace it (its methods are virtual).
  std::function<std::unique_ptr<signal::SignalRepository>(signal::SignalRepository::CredsProvider creds,
                                                          auth::TransactionalKeyStore& keys,
                                                          signal::LIDMappingStore::PnToLidFn pnToLid)>
      makeSignalRepository;

  // SocketConfig.logger: receives what this socket logs from its own threads
  // (worker, timers, WebSocket I/O), instead of the process-wide
  // log::setSink. Levels still come from log::setLevel / WA_LOG_LEVEL.
  log::Sink logger;

  // 1:1 calls (socket/calls.h): off by default, the socket then treats <call> like Baileys.
  voip::CallOptions calls;
};

}  // namespace wa::auth
