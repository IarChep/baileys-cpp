#pragma once
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "wa_proto.h"
#include "binary/node.h"
#include "common.h"
#include "types/message.h"
#include "utils/media.h"
#include "utils/video_thumbnail.h"

// Port of the content half of Baileys/src/Utils/messages.ts: building the
// proto.Message for sendMessage() (AnyMessageContent) and the outgoing
// WAMessage around it. Media content arrives with M3.
namespace wa::utils {

// Defaults/index.ts: joinLink prefixes of call links
inline constexpr const char* kCallVideoPrefix = "https://call.whatsapp.com/video/";
inline constexpr const char* kCallAudioPrefix = "https://call.whatsapp.com/voice/";

inline constexpr uint32_t kWaDefaultEphemeral = 7 * 24 * 60 * 60;

// WAUrlInfo: a link preview supplied by the caller (Baileys can fetch one;
// we don't fetch pages).
struct UrlInfo {  // WAUrlInfo
  std::string canonicalUrl;
  std::string matchedText;
  std::string title;
  std::string description;
  std::optional<Bytes> jpegThumbnail;
  std::string originalThumbnailUrl;
  // generateHighQualityLinkPreview: the uploaded full-size thumbnail
  std::optional<proto::Message_ImageMessage> highQualityThumbnail;
};

struct ContactCard {
  std::string displayName;
  std::string vcard;
};

struct PollContent {
  std::string name;
  std::vector<std::string> values;
  uint32_t selectableCount = 0;  // 0 = any number
  bool toAnnouncementGroup = false;
  std::optional<Bytes> messageSecret;
};

struct EventContent {
  std::string name;
  std::string description;
  int64_t startDateMs = 0;
  std::optional<int64_t> endDateMs;
  bool isCancelled = false;
  std::optional<bool> extraGuestsAllowed;
  bool isScheduleCall = false;
  // "audio" or "video": creates a call link (MessageGenerationOptions::getCallLink)
  // and sets it as the event's joinLink.
  std::string call;
  std::optional<proto::Message_LocationMessage> location;
  std::optional<Bytes> messageSecret;
};

struct GroupInviteContent {
  std::string inviteCode;
  int64_t inviteExpiration = 0;
  std::string text;
  std::string jid;
  std::string subject;
};

// A product card: the snapshot fields plus its image (uploaded like an image message).
struct ProductContent {
  proto::Message_ProductMessage_ProductSnapshot product;  // productImage is filled in
  MediaInput productImage;
  std::optional<std::string> businessOwnerJid, body, footer;
};

struct ButtonReplyContent {
  std::string displayText;
  std::string id;
  uint32_t index = 0;
  std::string type = "plain";  // "template" | "plain"
};

// AnyMediaMessageContent: the media plus the fields copied into the proto.
// Like Baileys, image thumbnails + dimensions and audio durations are computed
// when missing; video thumbnails and voice-note waveforms need a decoder, so
// pass them if you have them.
struct MediaMessageInput {
  MediaInput media;
  std::string caption;
  std::string mimetype;  // default per type (image/jpeg, video/mp4, ...)
  std::string fileName;  // documents: default "file"
  std::optional<Bytes> jpegThumbnail;
  std::optional<uint32_t> width, height;
  std::optional<uint32_t> seconds;  // audio/video duration
  bool ptt = false;                 // audio: voice note
  bool gifPlayback = false;         // video: play as GIF
  bool ptv = false;                 // video: round video note
  std::optional<Bytes> waveform;    // voice notes
  bool isAnimated = false;          // stickers
  // For media that is not a URL (a local file): what the upload is remembered by in
  // MessageGenerationOptions::mediaCache, so that sending it again - after the connection
  // dropped once it was uploaded - reuses the upload. Empty: no caching (URL media is keyed by
  // its URL). The caller makes it change when the content does (path, size, time).
  std::string cacheKey;
};

struct MediaUploadResult {
  std::string mediaUrl;
  std::string directPath;
  std::string metaHmac;
  int64_t ts = 0;
  std::string fbid;
};
// WAMediaUploadFunction: uploads `data` (encrypted, or plain for
// newsletters) and returns where it went.
using MediaUploadFn =
    std::function<MediaUploadResult(const Bytes& data, const MediaType& type, const std::string& fileEncSha256B64)>;

// SocketConfig.mediaCache (CacheStore): prepared media protos by
// "<type>:<url>", so media sent from a URL is uploaded once; media with a
// MediaMessageInput::cacheKey by "<type>/key:<cacheKey>", which no URL can match.
class MediaCache {
 public:
  virtual ~MediaCache() = default;
  virtual std::optional<Bytes> get(const std::string& key) = 0;
  virtual void set(const std::string& key, const Bytes& encodedMessage) = 0;
};
// In-memory MediaCache with a TTL.
[[nodiscard]] std::shared_ptr<MediaCache> makeMemoryMediaCache(std::chrono::milliseconds ttl = std::chrono::hours(1));

// Types/Message.ts AnyMessageContent: set exactly one content field, plus
// optional modifiers. `raw` sends a prepared proto.Message as-is.
struct AnyMessageContent {
  // --- content (one of) ---
  std::optional<std::string> text;
  std::optional<UrlInfo> linkPreview;  // unset: generated via MessageGenerationOptions::getUrlInfo
  bool noLinkPreview = false;          // Baileys' linkPreview: null
  std::optional<std::vector<ContactCard>> contacts;
  std::string contactsDisplayName;
  std::optional<proto::Message_LocationMessage> location;
  std::optional<proto::Message_ReactionMessage> react;  // key + text ("" removes)
  std::optional<WAMessageKey> deleteKey;                // "delete"
  std::optional<WAMessage> forward;
  bool forceForward = false;
  std::optional<uint32_t> disappearingMessagesInChat;  // seconds, 0 = off
  std::optional<GroupInviteContent> groupInvite;
  std::optional<WAMessageKey> pin;
  int pinType = 1;           // proto.PinInChatMessage.Type: 1 pin, 2 unpin
  uint32_t pinTime = 86400;  // seconds a pin lasts
  std::optional<ButtonReplyContent> buttonReply;
  std::optional<proto::Message_ListResponseMessage> listReply;
  std::optional<ProductContent> product;
  std::optional<EventContent> event;
  std::optional<PollContent> poll;
  std::optional<std::pair<uint32_t, uint32_t>> album;  // expected images, videos
  bool sharePhoneNumber = false;
  bool requestPhoneNumber = false;
  std::optional<bool> limitSharing;
  std::optional<proto::Message> raw;
  // media (MediaMessageInput::ptv turns a video into a round video note)
  std::optional<MediaMessageInput> image, video, audio, document, sticker;

  // --- modifiers ---
  bool viewOnce = false;
  std::vector<std::string> mentions;
  bool mentionAll = false;
  std::optional<WAMessageKey> edit;
  std::optional<proto::ContextInfo> contextInfo;
  std::optional<WAMessageKey> albumParentKey;
};

// MessageGenerationOptions(FromContent)
struct MessageGenerationOptions {
  std::string userJid;  // our JID (creds.me.id)
  std::optional<int64_t> timestampSec;
  std::optional<WAMessage> quoted;
  std::optional<uint32_t> ephemeralExpiration;
  std::string messageId;
  std::optional<uint32_t> backgroundArgb;
  std::optional<int> font;
  // media
  MediaUploadFn upload;
  std::string jid;                                 // the chat; newsletters get unencrypted media
  std::string tlsCaFile;                           // for MediaInput::url
  std::string proxy;                               // for MediaInput::url (Config::fetchAgent)
  // How to reach the host: as Config::addressCache / Config::ipFamily, which the socket fills in
  // when unset; outside a socket unset is the process's cache and either IP version.
  std::shared_ptr<CacheStore<std::string>> addressCache;
  std::optional<net::IpFamily> ipFamily;
  std::map<std::string, std::string> httpHeaders;  // for MediaInput::url (Config::options.headers)
  // Media encrypted with another type's keys (e.g. "thumbnail-link").
  std::string mediaTypeOverride;
  std::shared_ptr<MediaCache> mediaCache;  // the socket passes Config::mediaCache
  // Video thumbnails (the socket passes Config::videoThumbnailer; null =
  // none, e.g. when calling the utils directly).
  std::shared_ptr<VideoThumbnailer> videoThumbnailer;
  // Builds link previews for texts with a URL and no linkPreview (the
  // socket sets it to getUrlInfo unless Config::linkPreviews is off).
  std::function<std::optional<UrlInfo>(const std::string& url)> getUrlInfo;
  // Creates a call link token for EventContent::call (the socket sets it to
  // createCallLink): (type "audio"|"video", start time in seconds).
  std::function<std::optional<std::string>(const std::string& type, int64_t startTimeSec)> getCallLink;
};

// prepareWAMessageMedia: reads, encrypts and uploads the media, returning
// the <type>Message proto. `mediaType`: image|video|audio|document|sticker.
[[nodiscard]] proto::Message prepareWAMessageMedia(const MediaMessageInput& input, const MediaType& mediaType,
                                                   const MessageGenerationOptions& opts);

// messages.ts generateLinkPreviewIfRequired: the preview of the first URL in
// `text` (errors are logged and ignored).
[[nodiscard]] std::optional<UrlInfo> generateLinkPreviewIfRequired(
    const std::string& text, const std::function<std::optional<UrlInfo>(const std::string&)>& getUrlInfo);
[[nodiscard]] proto::Message generateWAMessageContent(const AnyMessageContent& content,
                                                      const MessageGenerationOptions& opts = {});
[[nodiscard]] WAMessage generateWAMessageFromContent(const std::string& jid, proto::Message message,
                                                     const MessageGenerationOptions& opts);
[[nodiscard]] WAMessage generateWAMessage(const std::string& jid, const AnyMessageContent& content,
                                          const MessageGenerationOptions& opts);

[[nodiscard]] proto::Message generateForwardMessageContent(const WAMessage& message, bool forceForward = false);
[[nodiscard]] proto::Message prepareDisappearingMessageSettingContent(uint32_t ephemeralExpiration);

// The content of a received message, ready to be sent again as-is (echo /
// copy): transport-only parts (sender-key distribution, messageContextInfo
// with its secrets) are dropped. nullopt for things that are not content
// (protocol messages, reactions, poll votes, event responses, empty stubs).
// Media keeps its url/directPath/mediaKey, so it is re-sent without upload.
[[nodiscard]] std::optional<proto::Message> resendableContent(const WAMessage& message);

// messages-send.ts getMessageType / getMediaType: the <message type=...> and
// <enc mediatype=...> attributes.
[[nodiscard]] std::string getMessageType(const proto::Message& message);
[[nodiscard]] std::string getMediaType(const proto::Message& message);

// generics.ts message ids and the participant-list hash.
[[nodiscard]] std::string generateMessageIDV2(const std::string& userId = "");
[[nodiscard]] std::string generateMessageID();
[[nodiscard]] std::string generateParticipantHashV2(std::vector<std::string> participants);

// messages.ts: the first https URL in `text` (URL_REGEX), if any.
[[nodiscard]] std::optional<std::string> extractUrlFromText(const std::string& text);
// messages.ts getDevice: which client made a message id (ios | web | android | desktop | unknown).
[[nodiscard]] std::string getDevice(const std::string& messageId);

// messages.ts: fold receipts / reactions / poll votes / event responses into
// a stored message (WebMessageInfo fields), one entry per author.
void updateMessageWithReceipt(proto::WebMessageInfo& msg, const proto::UserReceipt& receipt);
void updateMessageWithReaction(proto::WebMessageInfo& msg, proto::Reaction reaction);
void updateMessageWithPollUpdate(proto::WebMessageInfo& msg, const proto::PollUpdate& update);
void updateMessageWithEventResponse(proto::WebMessageInfo& msg, const proto::EventResponse& update);

// getAggregateVotesInPollMessage: each option with who voted for it (votes
// for unknown options land under "Unknown"). `msg` holds the poll creation
// message and its pollUpdates.
struct PollVoteAggregation {
  std::string name;
  std::vector<std::string> voters;
};
[[nodiscard]] std::vector<PollVoteAggregation> getAggregateVotesInPollMessage(const proto::WebMessageInfo& msg,
                                                                              const std::string& meId = "me");
// getAggregateResponsesInEventMessage: GOING / NOT_GOING / MAYBE with their
// responders. (Baileys reads a field its responses never carry and so always
// returns empty lists; this reads eventResponseMessage.response.)
struct EventResponseAggregation {
  std::string response;
  std::vector<std::string> responders;
};
[[nodiscard]] std::vector<EventResponseAggregation> getAggregateResponsesInEventMessage(
    const proto::WebMessageInfo& msg, const std::string& meId = "me");

// reporting-utils.ts
[[nodiscard]] bool shouldIncludeReportingToken(const proto::Message& message);
// <reporting><reporting_token v="2">..</reporting_token></reporting> for the
// encoded message (`msgProtobuf`, as encrypted), or nullopt.
[[nodiscard]] std::optional<binary::BinaryNode> getMessageReportingToken(const Bytes& msgProtobuf,
                                                                         const proto::Message& message,
                                                                         const WAMessageKey& key);

}  // namespace wa::utils
