#pragma once
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "socket/business.h"

namespace wa::socket {

// Socket/communities.ts (makeCommunitiesSocket), on the business socket.
class CommunitiesSocket : public BusinessSocket {
 public:
  CommunitiesSocket(auth::Config cfg, auth::AuthState& auth);
  ~CommunitiesSocket() override;
  CommunitiesSocket(const CommunitiesSocket&) = delete;
  CommunitiesSocket& operator=(const CommunitiesSocket&) = delete;

  // the same <iq xmlns="w:g2"> as groupQuery
  binary::BinaryNode communityQuery(const std::string& jid, const std::string& type,
                                    std::vector<binary::BinaryNode> content);
  GroupMetadata communityMetadata(const std::string& jid);
  // Every community we are in, keyed by jid (also emitted as groups.update).
  std::map<std::string, GroupMetadata> communityFetchAllParticipating();

  // Returns the new community's metadata (nullopt if it cannot be fetched).
  std::optional<GroupMetadata> communityCreate(const std::string& subject, const std::string& body);
  // Creates a group inside a community.
  std::optional<GroupMetadata> communityCreateGroup(const std::string& subject,
                                                    const std::vector<std::string>& participants,
                                                    const std::string& parentCommunityJid);
  void communityLeave(const std::string& id);
  void communityUpdateSubject(const std::string& jid, const std::string& subject);
  void communityUpdateDescription(const std::string& jid, const std::optional<std::string>& description);
  void communityLinkGroup(const std::string& groupJid, const std::string& parentCommunityJid);
  void communityUnlinkGroup(const std::string& groupJid, const std::string& parentCommunityJid);
  // `jid`: the community or one of its groups
  CommunityLinkedGroups communityFetchLinkedGroups(const std::string& jid);

  std::vector<std::map<std::string, std::string>> communityRequestParticipantsList(const std::string& jid);
  std::vector<GroupRequestResult> communityRequestParticipantsUpdate(const std::string& jid,
                                                                     const std::vector<std::string>& participants,
                                                                     const std::string& action);
  // remove also removes them from the linked groups
  std::vector<GroupParticipantResult> communityParticipantsUpdate(const std::string& jid,
                                                                  const std::vector<std::string>& participants,
                                                                  const std::string& action);

  std::optional<std::string> communityInviteCode(const std::string& jid);
  std::optional<std::string> communityRevokeInvite(const std::string& jid);
  std::optional<std::string> communityAcceptInvite(const std::string& code);  // the community jid
  GroupMetadata communityGetInviteInfo(const std::string& code);
  bool communityRevokeInviteV4(const std::string& communityJid, const std::string& invitedJid);
  std::optional<std::string> communityAcceptInviteV4(const WAMessageKey& key, proto::Message_GroupInviteMessage invite);

  void communityToggleEphemeral(const std::string& jid, uint32_t ephemeralExpiration);
  // announcement | not_announcement | locked | unlocked
  void communitySettingUpdate(const std::string& jid, const std::string& setting);
  // admin_add | all_member_add
  void communityMemberAddMode(const std::string& jid, const std::string& mode);
  // on | off
  void communityJoinApprovalMode(const std::string& jid, const std::string& mode);

 private:
  std::optional<GroupMetadata> parseGroupResult(const binary::BinaryNode& node);
};

}  // namespace wa::socket
