#pragma once
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "binary/node.h"

// Types/Contact.ts, Types/GroupMetadata.ts, Types/Call.ts.
// Every optional field doubles as "Partial<>" for update events.
namespace wa {

struct Contact {
  std::string id;
  std::optional<std::string> lid;
  std::optional<std::string> phoneNumber;
  std::optional<std::string> name;
  std::optional<std::string> notify;
  std::optional<std::string> username;
  std::optional<std::string> verifiedName;
  // "changed" when the picture changed, "removed", nullopt = unknown, or a URL
  std::optional<std::string> imgUrl;
  std::optional<std::string> status;
};

struct GroupParticipant {
  std::string id;
  std::optional<std::string> phoneNumber;
  std::optional<std::string> lid;
  std::optional<std::string> username;
  std::optional<std::string> admin;  // "admin" | "superadmin" | nullopt (null)
  std::optional<bool> isAdmin;
  std::optional<bool> isSuperAdmin;

  // JSON.stringify of the Baileys object (field order id, phoneNumber, lid,
  // username, admin), as stored in messageStubParameters.
  std::string toJson() const;
  static GroupParticipant fromJson(const std::string& text);
};

struct GroupMetadata {
  std::string id;
  std::optional<std::string> notify;
  std::optional<std::string> addressingMode;  // "pn" | "lid"
  std::optional<std::string> owner;
  std::optional<std::string> ownerPn;
  std::optional<std::string> ownerUsername;
  std::optional<std::string> ownerCountryCode;
  std::optional<std::string> subject;
  std::optional<std::string> subjectOwner;
  std::optional<std::string> subjectOwnerPn;
  std::optional<std::string> subjectOwnerUsername;
  std::optional<int64_t> subjectTime;
  std::optional<int64_t> creation;
  std::optional<std::string> desc;
  std::optional<std::string> descOwner;
  std::optional<std::string> descOwnerPn;
  std::optional<std::string> descOwnerUsername;
  std::optional<std::string> descId;
  std::optional<int64_t> descTime;
  std::optional<std::string> linkedParent;
  std::optional<bool> restrict;
  std::optional<bool> announce;
  std::optional<bool> memberAddMode;
  std::optional<bool> joinApprovalMode;
  std::optional<bool> isCommunity;
  std::optional<bool> isCommunityAnnounce;
  std::optional<int> size;
  std::vector<GroupParticipant> participants;
  std::optional<int64_t> ephemeralDuration;
  std::optional<std::string> inviteCode;
  std::optional<std::string> author;
  std::optional<std::string> authorPn;
  std::optional<std::string> authorUsername;
};

// groupParticipantsUpdate / communityParticipantsUpdate result entry
struct GroupParticipantResult {
  std::string status;  // the <participant error=...> code, "200" on success
  std::string jid;
  binary::BinaryNode content;  // the whole <participant> node
};
// groupRequestParticipantsUpdate result entry
struct GroupRequestResult {
  std::string status;
  std::string jid;
};

// communityFetchLinkedGroups
struct LinkedGroup {
  std::optional<std::string> id;
  std::string subject;
  std::optional<int64_t> creation;
  std::optional<std::string> owner;
  std::optional<int64_t> size;
};
struct CommunityLinkedGroups {
  std::string communityJid;
  bool isCommunity = false;
  std::vector<LinkedGroup> linkedGroups;
};

// A user's device (Signal/USync addressing).
struct JidWithDevice {
  std::string user;
  int device = 0;
  std::string server;
};

// WACallUpdateType
struct WACallEvent {
  std::string chatId;
  std::string from;
  std::optional<std::string> callerPn;
  std::optional<bool> isGroup;
  std::optional<std::string> groupJid;
  std::string id;
  int64_t dateMs = 0;  // Date
  std::optional<bool> isVideo;
  // "offer" | "ringing" | "timeout" | "reject" | "accept" | "terminate" |
  // "preaccept" | "transport" | "relaylatency"
  std::string status;
  bool offline = false;
  std::optional<double> latencyMs;
};

}  // namespace wa
