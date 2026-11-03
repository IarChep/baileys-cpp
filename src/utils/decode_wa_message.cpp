#include "utils/decode_wa_message.h"

#include "binary/jid.h"
#include "binary/node_utils.h"
#include "common.h"
#include "logger.h"
#include "utils/generics.h"
#include "wa_error.h"

namespace wa::utils {

using binary::attrOr;
using binary::BinaryNode;
using namespace binary;

std::string getDecryptionJid(const std::string& sender, signal::SignalRepository& repository) {
  if (isLidUser(sender) || isHostedLidUser(sender)) return sender;
  auto mapped = orThrow(repository.lidMapping().getLIDForPN(sender));
  return mapped && !mapped->empty() ? *mapped : sender;
}

namespace {
void storeMappingFromEnvelope(const BinaryNode& stanza, const std::string& sender, signal::SignalRepository& repository,
                              const std::string& decryptionJid) {
  const AddressingContext ctx = extractAddressingContext(stanza);
  if (!ctx.senderAlt.empty() && isLidUser(ctx.senderAlt) && isPnUser(sender) && decryptionJid == sender) {
    try {
      orThrow(repository.lidMapping().storeLIDPNMappings({{sender, ctx.senderAlt}}));
      orThrow(repository.migrateSession(sender, ctx.senderAlt));
      log::debug("Stored LID mapping from envelope: " + sender + " -> " + ctx.senderAlt);
    } catch (const std::exception& e) {
      log::warn(std::string("Failed to store LID mapping: ") + e.what());
    }
  }
}

std::string firstNonEmpty(std::initializer_list<std::string> v) {
  for (const auto& s : v)
    if (!s.empty()) return s;
  return "";
}
}  // namespace

AddressingContext extractAddressingContext(const BinaryNode& stanza) {
  AddressingContext ctx;
  const std::string sender = firstNonEmpty({attrOr(stanza, "participant"), attrOr(stanza, "from")});
  ctx.addressingMode = attrOr(stanza, "addressing_mode");
  if (ctx.addressingMode.empty())
    ctx.addressingMode = sender.size() >= 3 && sender.compare(sender.size() - 3, 3, "lid") == 0 ? "lid" : "pn";
  if (ctx.addressingMode == "lid") {
    ctx.senderAlt = firstNonEmpty(
        {attrOr(stanza, "participant_pn"), attrOr(stanza, "sender_pn"), attrOr(stanza, "peer_recipient_pn")});
    ctx.recipientAlt = attrOr(stanza, "recipient_pn");
  } else {
    ctx.senderAlt = firstNonEmpty(
        {attrOr(stanza, "participant_lid"), attrOr(stanza, "sender_lid"), attrOr(stanza, "peer_recipient_lid")});
    ctx.recipientAlt = attrOr(stanza, "recipient_lid");
  }
  return ctx;
}

DecodedMessage decodeMessageNode(const BinaryNode& stanza, const std::string& meId, const std::string& meLid) {
  const std::string msgId = attrOr(stanza, "id");
  const std::string from = attrOr(stanza, "from");
  const std::string participant = attrOr(stanza, "participant");
  const std::string recipient = attrOr(stanza, "recipient");
  if (msgId.empty()) throw WaError("Invalid message stanza: missing id attribute");
  if (from.empty()) throw WaError("Invalid message stanza: missing from attribute");

  const AddressingContext ctx = extractAddressingContext(stanza);
  auto isMe = [&](const std::string& j) { return !meId.empty() && areJidsSameUser(j, meId); };
  auto isMeLid = [&](const std::string& j) { return !meLid.empty() && areJidsSameUser(j, meLid); };

  std::string msgType, chatId, author;
  bool fromMe = false;
  if (isPnUser(from) || isLidUser(from) || isHostedLidUser(from) || isHostedPnUser(from)) {
    if (!recipient.empty() && !isJidMetaAI(recipient)) {
      if (!isMe(from) && !isMeLid(from)) throw WaError("receipient present, but msg not from me");
      fromMe = true;
      chatId = recipient;
    } else {
      // peer-routed self stanzas (history sync etc.) have no recipient
      fromMe = isMe(from) || isMeLid(from);
      chatId = from;
    }
    msgType = "chat";
    author = from;
  } else if (isJidGroup(from)) {
    if (participant.empty()) throw WaError("No participant in group message");
    fromMe = isMe(participant) || isMeLid(participant);
    msgType = "group";
    author = participant;
    chatId = from;
  } else if (isJidBroadcast(from)) {
    if (participant.empty()) throw WaError("No participant in group message");
    const bool isParticipantMe = isMe(participant);
    if (isJidStatusBroadcast(from)) msgType = isParticipantMe ? "direct_peer_status" : "other_status";
    else msgType = isParticipantMe ? "peer_broadcast" : "other_broadcast";
    fromMe = isParticipantMe;
    chatId = from;
    author = participant;
  } else if (isJidNewsletter(from)) {
    msgType = "newsletter";
    chatId = from;
    author = from;
    fromMe = isMe(from) || isMeLid(from);
  } else {
    throw WaError("Unknown message type");
  }

  DecodedMessage out;
  WAMessage& m = out.fullMessage;
  WAMessageKey& key = m.key;
  const bool group = isJidGroup(chatId);
  key.remoteJid = chatId;
  if (!group) {
    key.remoteJidAlt = ctx.senderAlt;
    key.remoteJidUsername =
        firstNonEmpty({attrOr(stanza, "peer_recipient_username"), attrOr(stanza, "recipient_username")});
  }
  key.fromMe = fromMe;
  key.id = msgId;
  key.participant = participant;
  if (group) key.participantAlt = ctx.senderAlt;
  if (!participant.empty()) key.participantUsername = attrOr(stanza, "participant_username");
  key.addressingMode = ctx.addressingMode;
  if (msgType == "newsletter") key.serverId = attrOr(stanza, "server_id");

  m.category = attrOr(stanza, "category");
  if (const auto t = parseUint(attrOr(stanza, "t", "0"))) m.info.set_messagetimestamp(*t);
  if (auto notify = attr(stanza, "notify")) m.info.set_pushname(*notify);
  m.info.set_broadcast(isJidBroadcast(from));
  if (fromMe) m.info.set_status(proto::WebMessageInfo_Status_SERVER_ACK);

  out.author = author;
  out.sender = msgType == "chat" ? author : chatId;
  return out;
}

void decryptMessageNode(const BinaryNode& stanza, DecodedMessage& decoded, signal::SignalRepository& repository) {
  WAMessage& full = decoded.fullMessage;
  const std::string& author = decoded.author;
  int decryptables = 0;
  auto setStub = [&](const std::string& text) {
    full.info.set_messagestubtype(proto::WebMessageInfo_StubType_CIPHERTEXT);
    full.info.clear_messagestubparameters();
    full.info.add_messagestubparameters(text);
  };

  for (const BinaryNode& child : getAllChildren(stanza)) {
    const std::string& tag = child.tag;
    const Bytes* content = std::get_if<Bytes>(&child.content);

    if (tag == "verified_name" && content) {
      proto::VerifiedNameCertificate cert;
      proto::VerifiedNameCertificate_Details details;
      if (cert.ParseFromArray(content->data(), static_cast<int>(content->size())) &&
          details.ParseFromString(cert.details()))
        full.info.set_verifiedbizname(details.verifiedname());
    }
    if (tag == "unavailable" && attrOr(child, "type") == "view_once") full.key.isViewOnce = true;
    if (tag == "enc") {
      if (auto count = attr(child, "count"); count && !count->empty()) {
        if (const auto n = parseInt(*count)) full.retryCount = static_cast<int>(*n);
      }
    }
    if (tag != "enc" && tag != "plaintext") continue;
    if (!content) continue;
    decryptables += 1;

    const std::string decryptionJid = getDecryptionJid(author, repository);
    if (tag != "plaintext") storeMappingFromEnvelope(stanza, author, repository, decryptionJid);

    const std::string e2eType = tag == "plaintext" ? "plaintext" : attrOr(child, "type");
    try {
      Bytes msgBuffer;
      if (e2eType == "skmsg") {
        msgBuffer = orThrow(repository.decryptGroupMessage(decoded.sender, author, *content));
      } else if (e2eType == "pkmsg" || e2eType == "msg") {
        msgBuffer = orThrow(repository.decryptMessage(decryptionJid, e2eType, *content));
      } else if (e2eType == "plaintext") {
        msgBuffer = *content;
      } else {
        throw std::runtime_error("Unknown e2e type: " + e2eType);
      }
      if (e2eType != "plaintext") msgBuffer = unpadRandomMax16(msgBuffer);

      proto::Message msg;
      if (!msg.ParseFromArray(msgBuffer.data(), static_cast<int>(msgBuffer.size())))
        throw std::runtime_error("invalid wire type");
      if (msg.has_devicesentmessage() && msg.devicesentmessage().has_message()) {
        proto::Message inner = msg.devicesentmessage().message();
        msg = std::move(inner);
      }
      if (msg.has_senderkeydistributionmessage()) {
        try {
          const auto& skdm = msg.senderkeydistributionmessage();
          const std::string& axolotl = skdm.axolotlsenderkeydistributionmessage();
          orThrow(repository.processSenderKeyDistributionMessage(skdm.groupid(), author,
                                                                 Bytes(axolotl.begin(), axolotl.end())));
        } catch (const std::exception& e) {
          log::error(std::string("failed to process sender key distribution message: ") + e.what());
        }
      }
      if (full.hasMessage()) full.mutableMessage()->MergeFrom(msg);
      else *full.mutableMessage() = std::move(msg);
    } catch (const std::exception& e) {
      log::error("failed to decrypt message " + full.key.id + " (" + e2eType + ") from " + author + ": " + e.what());
      setStub(e.what());
    }
  }

  if (!decryptables && !full.key.isViewOnce) setStub(kNoMessageFoundErrorText);
}

BinaryNode buildAckStanza(const BinaryNode& n, int errorCode, const std::string& meId) {
  BinaryNode stanza{"ack", {{"id", attrOr(n, "id")}, {"to", attrOr(n, "from")}, {"class", n.tag}}, {}};
  if (errorCode) stanza.attrs["error"] = std::to_string(errorCode);
  for (const char* k : {"participant", "recipient", "type"})
    if (auto v = attrOr(n, k); !v.empty()) stanza.attrs[k] = v;
  if (n.tag == "message" && !meId.empty()) stanza.attrs["from"] = meId;
  return stanza;
}

}  // namespace wa::utils
