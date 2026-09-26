#pragma once
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "socket/chats.h"
#include "types/contact.h"

namespace wa::socket {

// Socket/groups.ts (makeGroupsSocket).
class GroupsSocket : public ChatsSocket {
 public:
  GroupsSocket(auth::Config cfg, auth::AuthState& auth);
  ~GroupsSocket() override;
  GroupsSocket(const GroupsSocket&) = delete;
  GroupsSocket& operator=(const GroupsSocket&) = delete;

  // <iq xmlns="w:g2" type=get|set to=jid>
  binary::BinaryNode groupQuery(const std::string& jid, const std::string& type,
                                std::vector<binary::BinaryNode> content);
  GroupMetadata groupMetadata(const std::string& jid);
  // Every group we are in, keyed by jid (also emitted as groups.update).
  std::map<std::string, GroupMetadata> groupFetchAllParticipating();

  GroupMetadata groupCreate(const std::string& subject, const std::vector<std::string>& participants);
  void groupLeave(const std::string& id);
  void groupUpdateSubject(const std::string& jid, const std::string& subject);
  // nullopt removes the description
  void groupUpdateDescription(const std::string& jid, const std::optional<std::string>& description);

  // action: add | remove | promote | demote | modify
  std::vector<GroupParticipantResult> groupParticipantsUpdate(const std::string& jid,
                                                              const std::vector<std::string>& participants,
                                                              const std::string& action);
  // pending join requests: the attributes of each (jid, request_method, request_time, ...)
  std::vector<std::map<std::string, std::string>> groupRequestParticipantsList(const std::string& jid);
  // action: approve | reject
  std::vector<GroupRequestResult> groupRequestParticipantsUpdate(const std::string& jid,
                                                                 const std::vector<std::string>& participants,
                                                                 const std::string& action);

  std::optional<std::string> groupInviteCode(const std::string& jid);
  std::optional<std::string> groupRevokeInvite(const std::string& jid);   // the new code
  std::optional<std::string> groupAcceptInvite(const std::string& code);  // the group jid
  GroupMetadata groupGetInviteInfo(const std::string& code);
  // Revokes a v4 invite (GroupInviteMessage) sent to `invitedJid`.
  bool groupRevokeInviteV4(const std::string& groupJid, const std::string& invitedJid);
  // Accepts a GroupInviteMessage. `key`: the invite message's key, or just
  // remoteJid = the inviter. With a full key the invite is marked expired
  // (messages.update). Emits the GROUP_PARTICIPANT_ADD stub; returns the
  // result's `from`.
  std::optional<std::string> groupAcceptInviteV4(const WAMessageKey& key, proto::Message_GroupInviteMessage invite);

  // 0 turns disappearing messages off.
  void groupToggleEphemeral(const std::string& jid, uint32_t ephemeralExpiration);
  // announcement | not_announcement | locked | unlocked
  void groupSettingUpdate(const std::string& jid, const std::string& setting);
  // admin_add | all_member_add
  void groupMemberAddMode(const std::string& jid, const std::string& mode);
  // on | off
  void groupJoinApprovalMode(const std::string& jid, const std::string& mode);

 protected:
  // groupAcceptInviteV4 / communityAcceptInviteV4
  std::optional<std::string> acceptInviteV4(const WAMessageKey& key, proto::Message_GroupInviteMessage invite);
};

}  // namespace wa::socket
