#include "utils/messages.h"

#include <algorithm>
#include <regex>

#include "binary/jid.h"
#include "crypto/cipher.h"
#include "logger.h"
#include "utils/audio.h"
#include "utils/cache.h"
#include "utils/generics.h"
#include "utils/image.h"
#include "wa_error.h"

namespace wa::utils {

using google::protobuf::FieldDescriptor;
using google::protobuf::Reflection;

namespace {

Bytes toBytes(const std::string& s) { return Bytes(s.begin(), s.end()); }
std::string toStr(const Bytes& b) { return std::string(b.begin(), b.end()); }

// The first set field of `m` (Object.keys(m)[0] for a message built in order).
const FieldDescriptor* firstField(const proto::Message& m) {
  std::vector<const FieldDescriptor*> fields;
  m.GetReflection()->ListFields(m, &fields);
  return fields.empty() ? nullptr : fields.front();
}

const FieldDescriptor* fieldByJsonName(const proto::Message& m, const std::string& jsonName) {
  const auto* d = m.GetDescriptor();
  for (int i = 0; i < d->field_count(); i++)
    if (d->field(i)->json_name() == jsonName) return d->field(i);
  return nullptr;
}

// `m[field].contextInfo`, created if needed; nullptr when that content type
// has no contextInfo.
proto::ContextInfo* mutableContextInfo(proto::Message& m, const FieldDescriptor* field) {
  if (!field || field->cpp_type() != FieldDescriptor::CPPTYPE_MESSAGE || field->is_repeated()) return nullptr;
  google::protobuf::Message* inner = m.GetReflection()->MutableMessage(&m, field);
  const FieldDescriptor* ci = inner->GetDescriptor()->FindFieldByName("contextInfo");
  if (!ci || ci->message_type() != proto::ContextInfo::descriptor()) return nullptr;
  return static_cast<proto::ContextInfo*>(inner->GetReflection()->MutableMessage(inner, ci));
}

const proto::ContextInfo* contextInfoOf(const proto::Message& m, const FieldDescriptor* field) {
  if (!field || field->cpp_type() != FieldDescriptor::CPPTYPE_MESSAGE || field->is_repeated()) return nullptr;
  const google::protobuf::Message& inner = m.GetReflection()->GetMessage(m, field);
  const FieldDescriptor* ci = inner.GetDescriptor()->FindFieldByName("contextInfo");
  if (!ci || ci->message_type() != proto::ContextInfo::descriptor()) return nullptr;
  if (!inner.GetReflection()->HasField(inner, ci)) return nullptr;
  return static_cast<const proto::ContextInfo*>(&inner.GetReflection()->GetMessage(inner, ci));
}

proto::Message* normalizeMutable(proto::Message* content) {
  for (int i = 0; i < 5 && content; i++) {
    proto::Message_FutureProofMessage* inner = nullptr;
    if (content->has_ephemeralmessage()) inner = content->mutable_ephemeralmessage();
    else if (content->has_viewoncemessage()) inner = content->mutable_viewoncemessage();
    else if (content->has_documentwithcaptionmessage()) inner = content->mutable_documentwithcaptionmessage();
    else if (content->has_viewoncemessagev2()) inner = content->mutable_viewoncemessagev2();
    else if (content->has_viewoncemessagev2extension()) inner = content->mutable_viewoncemessagev2extension();
    else if (content->has_editedmessage()) inner = content->mutable_editedmessage();
    else if (content->has_associatedchildmessage()) inner = content->mutable_associatedchildmessage();
    else if (content->has_groupstatusmessage()) inner = content->mutable_groupstatusmessage();
    else if (content->has_groupstatusmessagev2()) inner = content->mutable_groupstatusmessagev2();
    if (!inner) break;
    content = inner->mutable_message();
  }
  return content;
}

}  // namespace

proto::Message prepareDisappearingMessageSettingContent(uint32_t ephemeralExpiration) {
  proto::Message m;
  auto* pm = m.mutable_ephemeralmessage()->mutable_message()->mutable_protocolmessage();
  pm->set_type(proto::Message_ProtocolMessage_Type_EPHEMERAL_SETTING);
  pm->set_ephemeralexpiration(ephemeralExpiration);
  return m;
}

proto::Message generateForwardMessageContent(const WAMessage& message, bool forceForward) {
  if (!message.hasMessage()) throw WaError("no content in message", 400);
  proto::Message content = *normalizeMessageContent(&message.message());
  const FieldDescriptor* key = firstField(content);
  if (!key) throw WaError("no content in message", 400);
  uint32_t score = 0;
  if (const proto::ContextInfo* ci = contextInfoOf(content, key)) score = ci->forwardingscore();
  score += message.key.fromMe && !forceForward ? 0 : 1;
  if (key->json_name() == "conversation") {
    const std::string text = content.conversation();
    content.clear_conversation();
    content.mutable_extendedtextmessage()->set_text(text);
    key = fieldByJsonName(content, "extendedTextMessage");
  }
  if (proto::ContextInfo* ci = mutableContextInfo(content, key)) {
    ci->Clear();
    if (score > 0) {
      ci->set_forwardingscore(score);
      ci->set_isforwarded(true);
    }
  }
  return content;
}

namespace {
// Sets `name` on a media proto when that type has the field.
void setField(google::protobuf::Message& m, const char* name, const std::string& v) {
  const FieldDescriptor* f = m.GetDescriptor()->FindFieldByName(name);
  if (f && f->cpp_type() == FieldDescriptor::CPPTYPE_STRING) m.GetReflection()->SetString(&m, f, v);
}
void setField(google::protobuf::Message& m, const char* name, uint64_t v) {
  const FieldDescriptor* f = m.GetDescriptor()->FindFieldByName(name);
  if (!f) return;
  const Reflection* r = m.GetReflection();
  switch (f->cpp_type()) {
    case FieldDescriptor::CPPTYPE_UINT32: r->SetUInt32(&m, f, static_cast<uint32_t>(v)); break;
    case FieldDescriptor::CPPTYPE_UINT64: r->SetUInt64(&m, f, v); break;
    case FieldDescriptor::CPPTYPE_INT32: r->SetInt32(&m, f, static_cast<int32_t>(v)); break;
    case FieldDescriptor::CPPTYPE_INT64: r->SetInt64(&m, f, static_cast<int64_t>(v)); break;
    default: break;
  }
}
void setBool(google::protobuf::Message& m, const char* name, bool v) {
  const FieldDescriptor* f = m.GetDescriptor()->FindFieldByName(name);
  if (f && f->cpp_type() == FieldDescriptor::CPPTYPE_BOOL) m.GetReflection()->SetBool(&m, f, v);
}

std::string defaultMimetype(const MediaType& t) {
  if (t == "image") return "image/jpeg";
  if (t == "video") return "video/mp4";
  if (t == "document") return "application/pdf";
  if (t == "audio") return "audio/ogg; codecs=opus";
  if (t == "sticker") return "image/webp";
  return "";
}
}  // namespace

std::shared_ptr<MediaCache> makeMemoryMediaCache(std::chrono::milliseconds ttl) {
  class Memory : public MediaCache {
   public:
    explicit Memory(std::chrono::milliseconds t) : cache_(t) {}
    std::optional<Bytes> get(const std::string& key) override { return cache_.get(key); }
    void set(const std::string& key, const Bytes& v) override { cache_.set(key, v); }

   private:
    TtlCache<std::string, Bytes> cache_;
  };
  return std::make_shared<Memory>(ttl);
}

proto::Message prepareWAMessageMedia(const MediaMessageInput& in, const MediaType& mediaType,
                                     const MessageGenerationOptions& opts) {
  if (!opts.upload) throw WaError("no upload function for media messages", 400);
  proto::Message m;
  const FieldDescriptor* field = fieldByJsonName(m, mediaType + "Message");
  if (!field) throw WaError("Invalid media type: " + mediaType, 400);

  // media from a URL, or with a caller's cacheKey, is uploaded once per cache lifetime (mediaCache)
  // "<type>:<url>" as Baileys keys it; a caller's key is "<type>/key:<key>". Media types have no ':'
  // or '/', so no URL can name a cacheKey's entry (and be handed someone else's upload).
  std::string cacheKey;
  if (opts.mediaCache && !in.cacheKey.empty()) {
    cacheKey = mediaType + "/key:" + in.cacheKey;
  } else if (opts.mediaCache && !in.media.url.empty()) {
    cacheKey = mediaType + ":" + in.media.url;
  }
  bool cacheHit = false;
  if (!cacheKey.empty()) {
    if (auto cached = opts.mediaCache->get(cacheKey);
        cached && m.ParseFromArray(cached->data(), static_cast<int>(cached->size()))) {
      log::debug("got media cache hit for " + cacheKey);
      cacheHit = true;
    } else {
      m.Clear();
    }
  }
  google::protobuf::Message& media = *m.GetReflection()->MutableMessage(&m, field);
  HttpOptions fetch;
  fetch.tlsCaFile = opts.tlsCaFile;
  fetch.proxy = opts.proxy;
  fetch.addressCache = opts.addressCache;
  fetch.ipFamily = opts.ipFamily.value_or(net::IpFamily::Any);
  fetch.headers = opts.httpHeaders;
  const Bytes plain = cacheHit ? Bytes{} : readMediaInput(in.media, fetch);

  if (cacheHit) {
    // the stored upload, with this call's fields applied below
  } else if (binary::isJidNewsletter(opts.jid)) {
    // newsletters are not end-to-end encrypted: raw upload, keyed by its hash
    const Bytes sha = crypto::sha256(plain);
    const MediaUploadResult up = opts.upload(plain, mediaType, base64Encode(sha));
    setField(media, "url", up.mediaUrl);
    setField(media, "directPath", up.directPath);
    setField(media, "fileSha256", toStr(sha));
    setField(media, "fileLength", static_cast<uint64_t>(plain.size()));
    if (mediaType == "sticker") setField(media, "stickerSentTs", static_cast<uint64_t>(unixTimestampMs()));
  } else {
    const EncryptedMedia enc = encryptMedia(plain, opts.mediaTypeOverride.empty() ? mediaType : opts.mediaTypeOverride);
    const MediaUploadResult up = opts.upload(enc.encrypted, mediaType, base64Encode(enc.fileEncSha256));
    setField(media, "url", up.mediaUrl);
    setField(media, "directPath", up.directPath);
    setField(media, "mediaKey", toStr(enc.mediaKey));
    setField(media, "fileEncSha256", toStr(enc.fileEncSha256));
    setField(media, "fileSha256", toStr(enc.fileSha256));
    setField(media, "fileLength", enc.fileLength);
    setField(media, "mediaKeyTimestamp", static_cast<uint64_t>(unixTimestampSeconds()));
  }
  // extra info Baileys computes from the original (failures only logged)
  std::optional<Bytes> jpegThumbnail = in.jpegThumbnail;
  std::optional<uint32_t> width = in.width, height = in.height, seconds = in.seconds;
  std::optional<Bytes> waveform = in.waveform;
  if (!cacheHit && !binary::isJidNewsletter(opts.jid)) {
    try {
      if (mediaType == "image" && !jpegThumbnail) {
        const ImageThumb thumb = extractImageThumb(plain);
        jpegThumbnail = thumb.jpeg;
        if (!width) {
          width = static_cast<uint32_t>(thumb.width);
          height = static_cast<uint32_t>(thumb.height);
        }
      }
      if (mediaType == "video" && !jpegThumbnail && opts.videoThumbnailer)
        jpegThumbnail = opts.videoThumbnailer->thumbnail(VideoSource{plain, in.media.filePath}, 32);
      if (mediaType == "audio" && !seconds)
        if (auto d = getAudioDuration(plain)) seconds = static_cast<uint32_t>(*d);  // uint32 field: truncated
      if (mediaType == "audio" && in.ptt && !waveform) waveform = getAudioWaveform(plain);
    } catch (const std::exception& e) {
      log::warn(std::string("failed to obtain extra info: ") + e.what());
    }
  }
  // ...uploadData: the caller's fields
  setField(media, "mimetype", in.mimetype.empty() ? defaultMimetype(mediaType) : in.mimetype);
  if (!in.caption.empty()) setField(media, "caption", in.caption);
  if (mediaType == "document") setField(media, "fileName", in.fileName.empty() ? "file" : in.fileName);
  if (jpegThumbnail) setField(media, "jpegThumbnail", toStr(*jpegThumbnail));
  if (width) setField(media, "width", static_cast<uint64_t>(*width));
  if (height) setField(media, "height", static_cast<uint64_t>(*height));
  if (seconds) setField(media, "seconds", static_cast<uint64_t>(*seconds));
  if (in.ptt) setBool(media, "ptt", true);
  if (in.gifPlayback) setBool(media, "gifPlayback", true);
  if (waveform) setField(media, "waveform", toStr(*waveform));
  if (in.isAnimated) setBool(media, "isAnimated", true);
  if (!cacheKey.empty() && !cacheHit) {
    log::debug("set media cache " + cacheKey);
    const std::string encoded = m.SerializeAsString();
    opts.mediaCache->set(cacheKey, Bytes(encoded.begin(), encoded.end()));
  }
  return m;
}

std::optional<UrlInfo> generateLinkPreviewIfRequired(
    const std::string& text, const std::function<std::optional<UrlInfo>(const std::string&)>& getUrlInfo) {
  const auto url = extractUrlFromText(text);
  if (!getUrlInfo || !url) return std::nullopt;
  try {
    return getUrlInfo(*url);
  } catch (const std::exception& e) {
    log::warn(std::string("url generation failed: ") + e.what());  // ignored, like Baileys
    return std::nullopt;
  }
}

proto::Message generateWAMessageContent(const AnyMessageContent& c, const MessageGenerationOptions& opts) {
  proto::Message m;
  if (c.text) {
    auto* ext = m.mutable_extendedtextmessage();
    ext->set_text(*c.text);
    std::optional<UrlInfo> urlInfo = c.linkPreview;
    if (!urlInfo && !c.noLinkPreview) urlInfo = generateLinkPreviewIfRequired(*c.text, opts.getUrlInfo);
    if (urlInfo) {
      ext->set_matchedtext(urlInfo->matchedText);
      if (urlInfo->jpegThumbnail) ext->set_jpegthumbnail(toStr(*urlInfo->jpegThumbnail));
      if (!urlInfo->description.empty()) ext->set_description(urlInfo->description);
      ext->set_title(urlInfo->title);
      ext->set_previewtype(proto::Message_ExtendedTextMessage_PreviewType_NONE);
      if (const auto& img = urlInfo->highQualityThumbnail) {
        ext->set_thumbnaildirectpath(img->directpath());
        ext->set_mediakey(img->mediakey());
        ext->set_mediakeytimestamp(img->mediakeytimestamp());
        ext->set_thumbnailwidth(img->width());
        ext->set_thumbnailheight(img->height());
        ext->set_thumbnailsha256(img->filesha256());
        ext->set_thumbnailencsha256(img->fileencsha256());
      }
    }
    if (opts.backgroundArgb) ext->set_backgroundargb(*opts.backgroundArgb);
    if (opts.font) ext->set_font(static_cast<proto::Message_ExtendedTextMessage_FontType>(*opts.font));
  } else if (c.contacts) {
    if (c.contacts->empty()) throw WaError("require atleast 1 contact", 400);
    if (c.contacts->size() == 1) {
      auto* cm = m.mutable_contactmessage();
      cm->set_displayname(c.contacts->front().displayName);
      cm->set_vcard(c.contacts->front().vcard);
    } else {
      auto* arr = m.mutable_contactsarraymessage();
      if (!c.contactsDisplayName.empty()) arr->set_displayname(c.contactsDisplayName);
      for (const auto& card : *c.contacts) {
        auto* cm = arr->add_contacts();
        cm->set_displayname(card.displayName);
        cm->set_vcard(card.vcard);
      }
    }
  } else if (c.location) {
    *m.mutable_locationmessage() = *c.location;
  } else if (c.react) {
    *m.mutable_reactionmessage() = *c.react;
    if (!c.react->sendertimestampms()) m.mutable_reactionmessage()->set_sendertimestampms(unixTimestampMs());
  } else if (c.deleteKey) {
    auto* pm = m.mutable_protocolmessage();
    *pm->mutable_key() = c.deleteKey->toProto();
    pm->set_type(proto::Message_ProtocolMessage_Type_REVOKE);
  } else if (c.forward) {
    m = generateForwardMessageContent(*c.forward, c.forceForward);
  } else if (c.disappearingMessagesInChat) {
    m = prepareDisappearingMessageSettingContent(*c.disappearingMessagesInChat);
  } else if (c.groupInvite) {
    auto* gi = m.mutable_groupinvitemessage();
    gi->set_invitecode(c.groupInvite->inviteCode);
    gi->set_inviteexpiration(c.groupInvite->inviteExpiration);
    gi->set_caption(c.groupInvite->text);
    gi->set_groupjid(c.groupInvite->jid);
    gi->set_groupname(c.groupInvite->subject);
  } else if (c.pin) {
    auto* pin = m.mutable_pininchatmessage();
    *pin->mutable_key() = c.pin->toProto();
    pin->set_type(static_cast<proto::Message_PinInChatMessage_Type>(c.pinType));
    pin->set_sendertimestampms(unixTimestampMs());
    m.mutable_messagecontextinfo()->set_messageaddondurationinsecs(c.pinType == 1 ? (c.pinTime ? c.pinTime : 86400)
                                                                                  : 0);
  } else if (c.buttonReply) {
    if (c.buttonReply->type == "template") {
      auto* t = m.mutable_templatebuttonreplymessage();
      t->set_selecteddisplaytext(c.buttonReply->displayText);
      t->set_selectedid(c.buttonReply->id);
      t->set_selectedindex(c.buttonReply->index);
    } else {
      auto* b = m.mutable_buttonsresponsemessage();
      b->set_selectedbuttonid(c.buttonReply->id);
      b->set_selecteddisplaytext(c.buttonReply->displayText);
      b->set_type(proto::Message_ButtonsResponseMessage_Type_DISPLAY_TEXT);
    }
  } else if (c.product) {
    MediaMessageInput img;
    img.media = c.product->productImage;
    const proto::Message imageMsg = prepareWAMessageMedia(img, "image", opts);
    auto* pm = m.mutable_productmessage();
    *pm->mutable_product() = c.product->product;
    *pm->mutable_product()->mutable_productimage() = imageMsg.imagemessage();
    if (c.product->businessOwnerJid) pm->set_businessownerjid(*c.product->businessOwnerJid);
    if (c.product->body) pm->set_body(*c.product->body);
    if (c.product->footer) pm->set_footer(*c.product->footer);
  } else if (c.listReply) {
    *m.mutable_listresponsemessage() = *c.listReply;
  } else if (c.event) {
    const EventContent& e = *c.event;
    auto* em = m.mutable_eventmessage();
    if (!e.call.empty() && opts.getCallLink) {
      if (const auto token = opts.getCallLink(e.call, e.startDateMs / 1000))
        em->set_joinlink((e.call == "audio" ? kCallAudioPrefix : kCallVideoPrefix) + *token);
    }
    const Bytes secret = e.messageSecret ? *e.messageSecret : crypto::randomBytes(32);
    m.mutable_messagecontextinfo()->set_messagesecret(toStr(secret));
    em->set_name(e.name);
    em->set_description(e.description);
    em->set_starttime(e.startDateMs / 1000);
    if (e.endDateMs) em->set_endtime(*e.endDateMs / 1000);
    em->set_iscanceled(e.isCancelled);
    if (e.extraGuestsAllowed) em->set_extraguestsallowed(*e.extraGuestsAllowed);
    em->set_isschedulecall(e.isScheduleCall);
    if (e.location) *em->mutable_location() = *e.location;
  } else if (c.poll) {
    const PollContent& p = *c.poll;
    if (p.selectableCount > p.values.size())
      throw WaError("poll.selectableCount in poll should be >= 0 and <= " + std::to_string(p.values.size()), 400);
    const Bytes secret = p.messageSecret ? *p.messageSecret : crypto::randomBytes(32);
    m.mutable_messagecontextinfo()->set_messagesecret(toStr(secret));
    proto::Message_PollCreationMessage* pc;
    if (p.toAnnouncementGroup) pc = m.mutable_pollcreationmessagev2();
    else if (p.selectableCount == 1) pc = m.mutable_pollcreationmessagev3();
    else pc = m.mutable_pollcreationmessage();
    pc->set_name(p.name);
    pc->set_selectableoptionscount(p.selectableCount);
    for (const auto& v : p.values) pc->add_options()->set_optionname(v);
  } else if (c.album) {
    m.mutable_albummessage()->set_expectedimagecount(c.album->first);
    m.mutable_albummessage()->set_expectedvideocount(c.album->second);
  } else if (c.sharePhoneNumber) {
    m.mutable_protocolmessage()->set_type(proto::Message_ProtocolMessage_Type_SHARE_PHONE_NUMBER);
  } else if (c.requestPhoneNumber) {
    m.mutable_requestphonenumbermessage();
  } else if (c.limitSharing) {
    auto* pm = m.mutable_protocolmessage();
    pm->set_type(proto::Message_ProtocolMessage_Type_LIMIT_SHARING);
    auto* ls = pm->mutable_limitsharing();
    ls->set_sharinglimited(*c.limitSharing);
    ls->set_trigger(proto::LimitSharing_TriggerType_CHAT_SETTING);
    ls->set_limitsharingsettingtimestamp(unixTimestampMs());
    ls->set_initiatedbyme(true);
  } else if (c.raw) {
    m = *c.raw;
  } else if (c.video && c.video->ptv) {
    proto::Message v = prepareWAMessageMedia(*c.video, "video", opts);
    *m.mutable_ptvmessage() = v.videomessage();
  } else if (c.image) {
    m = prepareWAMessageMedia(*c.image, "image", opts);
  } else if (c.video) {
    m = prepareWAMessageMedia(*c.video, "video", opts);
  } else if (c.audio) {
    m = prepareWAMessageMedia(*c.audio, "audio", opts);
  } else if (c.document) {
    m = prepareWAMessageMedia(*c.document, "document", opts);
  } else if (c.sticker) {
    m = prepareWAMessageMedia(*c.sticker, "sticker", opts);
  } else {
    throw WaError("Invalid message content: nothing to send", 400);
  }

  if (c.viewOnce) {
    proto::Message wrapped;
    *wrapped.mutable_viewoncemessage()->mutable_message() = std::move(m);
    m = std::move(wrapped);
  }

  if (!c.mentions.empty() || c.mentionAll) {
    // Baileys: Object.keys(m)[0]; we target the content field itself.
    const std::string type = getContentType(&m);
    const FieldDescriptor* f = type.empty() ? firstField(m) : fieldByJsonName(m, type);
    const bool hadContextInfo = contextInfoOf(m, f) != nullptr;
    if (proto::ContextInfo* ci = mutableContextInfo(m, f)) {
      for (const auto& j : c.mentions) ci->add_mentionedjid(j);
      // a fresh contextInfo gets nonJidMentions explicitly (0 or 1), as in Baileys
      if (c.mentionAll || !hadContextInfo) ci->set_nonjidmentions(c.mentionAll ? 1 : 0);
    }
  }

  if (c.edit) {
    proto::Message wrapped;
    auto* pm = wrapped.mutable_protocolmessage();
    *pm->mutable_key() = c.edit->toProto();
    *pm->mutable_editedmessage() = std::move(m);
    pm->set_timestampms(unixTimestampMs());
    pm->set_type(proto::Message_ProtocolMessage_Type_MESSAGE_EDIT);
    m = std::move(wrapped);
  }

  if (c.contextInfo) {
    if (proto::ContextInfo* ci = mutableContextInfo(m, firstField(m))) ci->MergeFrom(*c.contextInfo);
  }

  if (c.albumParentKey) {
    auto* assoc = m.mutable_messagecontextinfo()->mutable_messageassociation();
    assoc->set_associationtype(proto::MessageAssociation_AssociationType_MEDIA_ALBUM);
    *assoc->mutable_parentmessagekey() = c.albumParentKey->toProto();
  }

  if (shouldIncludeReportingToken(m) && m.messagecontextinfo().messagesecret().empty())
    m.mutable_messagecontextinfo()->set_messagesecret(toStr(crypto::randomBytes(32)));
  return m;
}

WAMessage generateWAMessageFromContent(const std::string& jid, proto::Message message,
                                       const MessageGenerationOptions& opts) {
  const int64_t timestamp = opts.timestampSec ? *opts.timestampSec : unixTimestampSeconds();
  proto::Message* inner = normalizeMutable(&message);
  const std::string keyName = getContentType(inner);
  const FieldDescriptor* key = keyName.empty() ? nullptr : fieldByJsonName(*inner, keyName);

  if (opts.quoted && !binary::isJidNewsletter(jid) && key) {
    const WAMessage& quoted = *opts.quoted;
    std::string participant = quoted.key.fromMe                    ? opts.userJid
                              : !quoted.info.participant().empty() ? quoted.info.participant()
                              : !quoted.key.participant.empty()    ? quoted.key.participant
                                                                   : quoted.key.remoteJid;
    proto::Message quotedMsg;
    if (quoted.hasMessage()) {
      const proto::Message* qn = normalizeMessageContent(&quoted.message());
      const std::string qType = getContentType(qn);
      if (const FieldDescriptor* qf = qType.empty() ? nullptr : fieldByJsonName(*qn, qType)) {
        // strip every other property, and the quoted content's own contextInfo
        const Reflection* r = qn->GetReflection();
        if (qf->cpp_type() == FieldDescriptor::CPPTYPE_MESSAGE) {
          quotedMsg.GetReflection()->MutableMessage(&quotedMsg, qf)->CopyFrom(r->GetMessage(*qn, qf));
          if (proto::ContextInfo* ci = mutableContextInfo(quotedMsg, qf)) {
            (void)ci;
            google::protobuf::Message* body = quotedMsg.GetReflection()->MutableMessage(&quotedMsg, qf);
            body->GetReflection()->ClearField(body, body->GetDescriptor()->FindFieldByName("contextInfo"));
          }
        } else if (qf->cpp_type() == FieldDescriptor::CPPTYPE_STRING) {
          quotedMsg.GetReflection()->SetString(&quotedMsg, qf, r->GetString(*qn, qf));
        }
      }
    }
    if (proto::ContextInfo* ci = mutableContextInfo(*inner, key)) {
      ci->set_participant(binary::jidNormalizedUser(participant));
      ci->set_stanzaid(quoted.key.id);
      *ci->mutable_quotedmessage() = quotedMsg;
      if (jid != quoted.key.remoteJid) ci->set_remotejid(quoted.key.remoteJid);
    }
  }

  if (opts.ephemeralExpiration && *opts.ephemeralExpiration && key && keyName != "protocolMessage" &&
      keyName != "ephemeralMessage" && !binary::isJidNewsletter(jid)) {
    if (proto::ContextInfo* ci = mutableContextInfo(*inner, key)) ci->set_expiration(*opts.ephemeralExpiration);
  }

  WAMessage out;
  out.key.remoteJid = jid;
  out.key.fromMe = true;
  out.key.id = !opts.messageId.empty() ? opts.messageId : generateMessageIDV2();
  *out.mutableMessage() = std::move(message);
  out.info.set_messagetimestamp(static_cast<uint64_t>(timestamp));
  if (binary::isJidGroup(jid) || binary::isJidStatusBroadcast(jid)) out.info.set_participant(opts.userJid);
  out.info.set_status(proto::WebMessageInfo_Status_PENDING);
  return out;
}

WAMessage generateWAMessage(const std::string& jid, const AnyMessageContent& content,
                            const MessageGenerationOptions& opts) {
  return generateWAMessageFromContent(jid, generateWAMessageContent(content, opts), opts);
}

std::optional<proto::Message> resendableContent(const WAMessage& message) {
  if (!message.hasMessage()) return std::nullopt;
  proto::Message copy = message.message();
  copy.clear_senderkeydistributionmessage();
  copy.clear_messagecontextinfo();
  const proto::Message* n = normalizeMessageContent(&copy);
  if (!n || getContentType(n).empty() || n->has_protocolmessage() || n->has_reactionmessage() ||
      n->has_pollupdatemessage() || n->has_enceventresponsemessage() || n->has_encreactionmessage())
    return std::nullopt;
  return copy;
}

std::string getMediaType(const proto::Message& m) {
  if (m.has_imagemessage()) return "image";
  if (m.has_videomessage()) return m.videomessage().gifplayback() ? "gif" : "video";
  if (m.has_audiomessage()) return m.audiomessage().ptt() ? "ptt" : "audio";
  if (m.has_contactmessage()) return "vcard";
  if (m.has_documentmessage()) return "document";
  if (m.has_contactsarraymessage()) return "contact_array";
  if (m.has_livelocationmessage()) return "livelocation";
  if (m.has_stickermessage()) return "sticker";
  if (m.has_listmessage()) return "list";
  if (m.has_listresponsemessage()) return "list_response";
  if (m.has_buttonsresponsemessage()) return "buttons_response";
  if (m.has_ordermessage()) return "order";
  if (m.has_productmessage()) return "product";
  if (m.has_interactiveresponsemessage()) return "native_flow_response";
  if (m.has_groupinvitemessage()) return "url";
  return "";
}

std::string getMessageType(const proto::Message& message) {
  const proto::Message* n = normalizeMessageContent(&message);
  if (!n) return "text";
  if (n->has_reactionmessage() || n->has_encreactionmessage()) return "reaction";
  if (n->has_pollcreationmessage() || n->has_pollcreationmessagev2() || n->has_pollcreationmessagev3() ||
      n->has_pollupdatemessage())
    return "poll";
  if (n->has_eventmessage()) return "event";
  if (!getMediaType(*n).empty()) return "media";
  return "text";
}

std::string generateMessageIDV2(const std::string& userId) {
  Bytes data(8 + 20 + 16, 0);
  const uint64_t now = static_cast<uint64_t>(unixTimestampSeconds());
  for (int i = 0; i < 8; i++) data[i] = static_cast<uint8_t>(now >> (56 - 8 * i));
  if (!userId.empty()) {
    const std::string user = binary::jidDecode(userId).user;
    if (!user.empty()) {
      // Buffer.write truncates at the 20-byte region's end (the random part follows)
      const std::string s = user + "@c.us";
      for (size_t i = 0; i < s.size() && 8 + i < data.size(); i++) data[8 + i] = static_cast<uint8_t>(s[i]);
    }
  }
  const Bytes random = crypto::randomBytes(16);
  std::copy(random.begin(), random.end(), data.begin() + 28);
  std::string hex = toHex(crypto::sha256(data));
  std::transform(hex.begin(), hex.end(), hex.begin(), ::toupper);
  return "3EB0" + hex.substr(0, 18);
}

std::string generateMessageID() {
  std::string hex = toHex(crypto::randomBytes(18));
  std::transform(hex.begin(), hex.end(), hex.begin(), ::toupper);
  return "3EB0" + hex;
}

std::string generateParticipantHashV2(std::vector<std::string> participants) {
  std::sort(participants.begin(), participants.end());
  std::string joined;
  for (const auto& p : participants) joined += p;
  return "2:" + base64Encode(crypto::sha256(toBytes(joined))).substr(0, 6);
}

// ---------------------------------------------------------------- messages.ts helpers

std::optional<std::string> extractUrlFromText(const std::string& text) {
  static const std::regex kUrl(R"(https:\/\/(?![^:@\/\s]+:[^:@\/\s]+@)[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(:\d+)?(\/[^\s]*)?)");
  std::smatch m;
  if (!std::regex_search(text, m, kUrl)) return std::nullopt;
  return m.str(0);
}

std::string getDevice(const std::string& id) {
  static const std::regex ios("^3A.{18}$"), web("^3E.{20}$"), android("^(.{21}|.{32})$"), desktop("^(3F|.{18}$)");
  if (std::regex_search(id, ios)) return "ios";
  if (std::regex_search(id, web)) return "web";
  if (std::regex_search(id, android)) return "android";
  if (std::regex_search(id, desktop)) return "desktop";
  return "unknown";
}

namespace {
std::string author(const proto::MessageKey& k, const std::string& meId = "me") {
  return getKeyAuthor(WAMessageKey::fromProto(k), meId);
}
// Keeps the entries whose author differs from `authorId` (in order).
template <class Repeated, class KeyOf>
void dropAuthor(Repeated* list, const std::string& authorId, KeyOf keyOf) {
  Repeated kept;
  for (const auto& e : *list)
    if (author(keyOf(e)) != authorId) *kept.Add() = e;
  list->Swap(&kept);
}
}  // namespace

void updateMessageWithReceipt(proto::WebMessageInfo& msg, const proto::UserReceipt& receipt) {
  for (auto& r : *msg.mutable_userreceipt()) {
    if (r.userjid() == receipt.userjid()) {
      r.MergeFrom(receipt);  // Object.assign
      return;
    }
  }
  *msg.add_userreceipt() = receipt;
}

void updateMessageWithReaction(proto::WebMessageInfo& msg, proto::Reaction reaction) {
  const std::string authorId = author(reaction.key());
  dropAuthor(msg.mutable_reactions(), authorId,
             [](const proto::Reaction& r) -> const proto::MessageKey& { return r.key(); });
  if (!reaction.has_text()) reaction.set_text("");
  *msg.add_reactions() = std::move(reaction);
}

void updateMessageWithPollUpdate(proto::WebMessageInfo& msg, const proto::PollUpdate& update) {
  const std::string authorId = author(update.pollupdatemessagekey());
  dropAuthor(msg.mutable_pollupdates(), authorId,
             [](const proto::PollUpdate& u) -> const proto::MessageKey& { return u.pollupdatemessagekey(); });
  if (update.vote().selectedoptions_size()) *msg.add_pollupdates() = update;
}

void updateMessageWithEventResponse(proto::WebMessageInfo& msg, const proto::EventResponse& update) {
  const std::string authorId = author(update.eventresponsemessagekey());
  dropAuthor(msg.mutable_eventresponses(), authorId,
             [](const proto::EventResponse& u) -> const proto::MessageKey& { return u.eventresponsemessagekey(); });
  *msg.add_eventresponses() = update;
}

std::vector<PollVoteAggregation> getAggregateVotesInPollMessage(const proto::WebMessageInfo& msg,
                                                                const std::string& meId) {
  const proto::Message& m = msg.message();
  const auto& opts = m.pollcreationmessage().options_size()     ? m.pollcreationmessage().options()
                     : m.pollcreationmessagev2().options_size() ? m.pollcreationmessagev2().options()
                                                                : m.pollcreationmessagev3().options();
  std::vector<std::string> order;  // option hashes, in insertion order
  std::map<std::string, PollVoteAggregation> byHash;
  for (const auto& opt : opts) {
    const std::string& name = opt.optionname();
    const Bytes h = crypto::sha256(Bytes(name.begin(), name.end()));
    const std::string hash(h.begin(), h.end());
    if (!byHash.count(hash)) order.push_back(hash);
    byHash[hash] = {name, {}};
  }
  for (const auto& update : msg.pollupdates()) {
    if (!update.has_vote()) continue;
    for (const std::string& option : update.vote().selectedoptions()) {
      auto it = byHash.find(option);
      if (it == byHash.end()) {
        order.push_back(option);
        it = byHash.emplace(option, PollVoteAggregation{"Unknown", {}}).first;
      }
      it->second.voters.push_back(author(update.pollupdatemessagekey(), meId));
    }
  }
  std::vector<PollVoteAggregation> out;
  for (const auto& h : order) out.push_back(byHash[h]);
  return out;
}

std::vector<EventResponseAggregation> getAggregateResponsesInEventMessage(const proto::WebMessageInfo& msg,
                                                                          const std::string& meId) {
  std::vector<EventResponseAggregation> out{{"GOING", {}}, {"NOT_GOING", {}}, {"MAYBE", {}}};
  for (const auto& update : msg.eventresponses()) {
    if (!update.eventresponsemessage().has_response()) continue;
    const std::string type =
        proto::Message_EventResponseMessage_EventResponseType_Name(update.eventresponsemessage().response());
    for (auto& agg : out)
      if (agg.response == type) agg.responders.push_back(author(update.eventresponsemessagekey(), meId));
  }
  return out;
}

}  // namespace wa::utils
