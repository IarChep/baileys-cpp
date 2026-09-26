#pragma once
#include <optional>
#include <string>
#include <vector>

#include "WAProto.pb.h"

// Types/Message.ts: WAMessageKey, WAMessage and friends.
//
// Optional string fields use "" for "absent" (Baileys' undefined), which is
// what every consumer in Baileys tests for (`key.participant || ...`).
namespace wa {

struct WAMessageKey {
  std::string remoteJid;
  bool fromMe = false;
  std::string id;
  std::string participant;
  // Baileys additions (not part of proto.MessageKey)
  std::string remoteJidAlt;
  std::string remoteJidUsername;
  std::string participantAlt;
  std::string participantUsername;
  std::string serverId;        // newsletter messages: `server_id`
  std::string addressingMode;  // "pn" | "lid"
  bool isViewOnce = false;

  proto::MessageKey toProto() const;
  static WAMessageKey fromProto(const proto::MessageKey& k);
};

// proto.IWebMessageInfo & { key: WAMessageKey; category; retryCount }.
// `info` carries everything except the key (info.key is ignored; use toProto()
// for a complete WebMessageInfo).
struct WAMessage {
  WAMessageKey key;
  proto::WebMessageInfo info;
  std::string category;
  int retryCount = 0;

  bool hasMessage() const { return info.has_message(); }
  const proto::Message& message() const { return info.message(); }
  proto::Message* mutableMessage() { return info.mutable_message(); }
  bool hasStub() const { return info.has_messagestubtype() && info.messagestubtype() != 0; }
  std::string firstStubParameter() const {
    return info.messagestubparameters_size() ? info.messagestubparameters(0) : std::string();
  }

  proto::WebMessageInfo toProto() const;
  static WAMessage fromProto(const proto::WebMessageInfo& info);
  static WAMessage fromProto(proto::WebMessageInfo&& info);
};

// WAMessageUpdate: `update` holds the changed fields only (presence = changed).
struct WAMessageUpdate {
  WAMessageKey key;
  proto::WebMessageInfo update;
  bool messageDeleted = false;  // update.message === null (revoke)
};

// MessageUserReceiptUpdate
struct MessageUserReceiptUpdate {
  WAMessageKey key;
  proto::UserReceipt receipt;
};

struct MessageReaction {
  WAMessageKey key;  // the message reacted to
  proto::Reaction reaction;
};

// 'append' | 'notify'
using MessageUpsertType = std::string;

}  // namespace wa

namespace wa {
// JSON of a WAMessageKey as Baileys serializes the plain object (undefined
// fields omitted), e.g. inside creds.processedHistoryMessages.
std::string messageKeyToJson(const WAMessageKey& key);
}  // namespace wa
