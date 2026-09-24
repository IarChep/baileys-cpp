#include "socket/communities.h"

#include "binary/jid.h"
#include "binary/node_utils.h"
#include "logger.h"
#include "utils/group_metadata.h"
#include "utils/messages.h"

namespace wa::socket {

using binary::BinaryNode;
using binary::node;

namespace {
std::vector<BinaryNode> participantNodes(const std::vector<std::string>& jids) {
  std::vector<BinaryNode> out;
  for (const auto& j : jids) out.push_back(node("participant", {{"jid", j}}));
  return out;
}
Bytes utf8(const std::string& s) { return Bytes(s.begin(), s.end()); }
std::optional<int64_t> num(const BinaryNode& n, const char* key) {
  try {
    const std::string v = binary::attrOr(n, key);
    if (!v.empty()) return std::stoll(v);
  } catch (...) {
  }
  return std::nullopt;
}
}  // namespace

CommunitiesSocket::CommunitiesSocket(auth::Config cfg, auth::AuthState& auth)
    : MessagesRecvSocket(std::move(cfg), auth) {
  onNode("CB:ib,,dirty", [this](const BinaryNode& n) {
    const BinaryNode* dirty = binary::getChild(n, "dirty");
    if (!dirty || binary::attrOr(*dirty, "type") != "communities") return;
    communityFetchAllParticipating();
    cleanDirtyBits("groups");
  });
}

CommunitiesSocket::~CommunitiesSocket() { shutdown(); }

BinaryNode CommunitiesSocket::communityQuery(const std::string& jid, const std::string& type,
                                             std::vector<BinaryNode> content) {
  return groupQuery(jid, type, std::move(content));
}

GroupMetadata CommunitiesSocket::communityMetadata(const std::string& jid) {
  return utils::extractCommunityMetadata(communityQuery(jid, "get", {node("query", {{"request", "interactive"}})}));
}

std::map<std::string, GroupMetadata> CommunitiesSocket::communityFetchAllParticipating() {
  const BinaryNode result = query(node(
      "iq", {{"to", "@g.us"}, {"xmlns", "w:g2"}, {"type", "get"}},
      std::vector<BinaryNode>{node("participating", {},
                                   std::vector<BinaryNode>{node("participants"), node("description")})}));
  std::map<std::string, GroupMetadata> data;
  std::vector<std::string> order;
  if (const BinaryNode* communities = binary::getChild(result, "communities")) {
    for (const BinaryNode* c : binary::getChildren(*communities, "community")) {
      GroupMetadata meta = utils::extractCommunityMetadata(node("result", {}, std::vector<BinaryNode>{*c}));
      if (!data.count(meta.id)) order.push_back(meta.id);
      data[meta.id] = std::move(meta);
    }
  }
  GroupsUpdate update;
  for (const auto& id : order) update.updates.push_back(data[id]);
  ev.emit(update);
  return data;
}

std::optional<GroupMetadata> CommunitiesSocket::parseGroupResult(const BinaryNode& n) {
  const BinaryNode* group = binary::getChild(n, "group");
  if (!group) return std::nullopt;
  try {
    return groupMetadata(binary::attrOr(*group, "id") + "@g.us");
  } catch (const std::exception& e) {
    log::error(std::string("Error parsing group metadata: ") + e.what());
    return std::nullopt;
  }
}

std::optional<GroupMetadata> CommunitiesSocket::communityCreate(const std::string& subject, const std::string& body) {
  const std::string descriptionId = utils::generateMessageID().substr(0, 12);
  const BinaryNode result = communityQuery(
      "@g.us", "set",
      {node("create", {{"subject", subject}},
            std::vector<BinaryNode>{
                node("description", {{"id", descriptionId}}, std::vector<BinaryNode>{node("body", {}, utf8(body))}),
                node("parent", {{"default_membership_approval_mode", "request_required"}}),
                node("allow_non_admin_sub_group_creation"), node("create_general_chat")})});
  return parseGroupResult(result);
}

std::optional<GroupMetadata> CommunitiesSocket::communityCreateGroup(const std::string& subject,
                                                                     const std::vector<std::string>& participants,
                                                                     const std::string& parentCommunityJid) {
  std::vector<BinaryNode> content = participantNodes(participants);
  content.push_back(node("linked_parent", {{"jid", parentCommunityJid}}));
  const BinaryNode result = communityQuery(
      "@g.us", "set", {node("create", {{"subject", subject}, {"key", utils::generateMessageIDV2()}}, std::move(content))});
  return parseGroupResult(result);
}

void CommunitiesSocket::communityLeave(const std::string& id) {
  communityQuery("@g.us", "set", {node("leave", {}, std::vector<BinaryNode>{node("community", {{"id", id}})})});
}

void CommunitiesSocket::communityUpdateSubject(const std::string& jid, const std::string& subject) {
  communityQuery(jid, "set", {node("subject", {}, utf8(subject))});
}

void CommunitiesSocket::communityUpdateDescription(const std::string& jid,
                                                   const std::optional<std::string>& description) {
  const GroupMetadata meta = communityMetadata(jid);
  BinaryNode desc = node("description");
  const bool set = description && !description->empty();
  if (set) desc.attrs["id"] = utils::generateMessageID();
  else desc.attrs["delete"] = "true";
  if (meta.descId && !meta.descId->empty()) desc.attrs["prev"] = *meta.descId;
  if (set) desc.content = std::vector<BinaryNode>{node("body", {}, utf8(*description))};
  communityQuery(jid, "set", {desc});
}

void CommunitiesSocket::communityLinkGroup(const std::string& groupJid, const std::string& parentCommunityJid) {
  communityQuery(parentCommunityJid, "set",
                 {node("links", {},
                       std::vector<BinaryNode>{node("link", {{"link_type", "sub_group"}},
                                                    std::vector<BinaryNode>{node("group", {{"jid", groupJid}})})})});
}

void CommunitiesSocket::communityUnlinkGroup(const std::string& groupJid, const std::string& parentCommunityJid) {
  communityQuery(parentCommunityJid, "set",
                 {node("unlink", {{"unlink_type", "sub_group"}},
                       std::vector<BinaryNode>{node("group", {{"jid", groupJid}})})});
}

CommunityLinkedGroups CommunitiesSocket::communityFetchLinkedGroups(const std::string& jid) {
  CommunityLinkedGroups out;
  out.communityJid = jid;
  // a sub-group knows its community; a community has no linked parent
  const GroupMetadata meta = groupMetadata(jid);
  if (meta.linkedParent && !meta.linkedParent->empty()) out.communityJid = *meta.linkedParent;
  else out.isCommunity = true;

  const BinaryNode result = communityQuery(out.communityJid, "get", {node("sub_groups")});
  if (const BinaryNode* sub = binary::getChild(result, "sub_groups")) {
    for (const BinaryNode* g : binary::getChildren(*sub, "group")) {
      LinkedGroup lg;
      if (const std::string id = binary::attrOr(*g, "id"); !id.empty()) lg.id = binary::jidEncode(id, "g.us");
      lg.subject = binary::attrOr(*g, "subject");
      lg.creation = num(*g, "creation");
      if (const std::string c = binary::attrOr(*g, "creator"); !c.empty()) lg.owner = binary::jidNormalizedUser(c);
      lg.size = num(*g, "size");
      out.linkedGroups.push_back(std::move(lg));
    }
  }
  return out;
}

std::vector<std::map<std::string, std::string>> CommunitiesSocket::communityRequestParticipantsList(
    const std::string& jid) {
  return utils::membershipApprovalRequests(communityQuery(jid, "get", {node("membership_approval_requests")}));
}

std::vector<GroupRequestResult> CommunitiesSocket::communityRequestParticipantsUpdate(
    const std::string& jid, const std::vector<std::string>& participants, const std::string& action) {
  const BinaryNode result = communityQuery(
      jid, "set",
      {node("membership_requests_action", {}, std::vector<BinaryNode>{node(action, {}, participantNodes(participants))})});
  return utils::membershipRequestResults(result, action);
}

std::vector<GroupParticipantResult> CommunitiesSocket::communityParticipantsUpdate(
    const std::string& jid, const std::vector<std::string>& participants, const std::string& action) {
  BinaryNode n = node(action, {}, participantNodes(participants));
  if (action == "remove") n.attrs["linked_groups"] = "true";
  return utils::participantResults(communityQuery(jid, "set", {n}), action);
}

std::optional<std::string> CommunitiesSocket::communityInviteCode(const std::string& jid) {
  return groupInviteCode(jid);
}

std::optional<std::string> CommunitiesSocket::communityRevokeInvite(const std::string& jid) {
  return groupRevokeInvite(jid);
}

std::optional<std::string> CommunitiesSocket::communityAcceptInvite(const std::string& code) {
  const BinaryNode result = communityQuery("@g.us", "set", {node("invite", {{"code", code}})});
  const BinaryNode* community = binary::getChild(result, "community");
  return community ? binary::attr(*community, "jid") : std::nullopt;
}

GroupMetadata CommunitiesSocket::communityGetInviteInfo(const std::string& code) {
  return utils::extractCommunityMetadata(communityQuery("@g.us", "get", {node("invite", {{"code", code}})}));
}

bool CommunitiesSocket::communityRevokeInviteV4(const std::string& communityJid, const std::string& invitedJid) {
  return groupRevokeInviteV4(communityJid, invitedJid);
}

std::optional<std::string> CommunitiesSocket::communityAcceptInviteV4(const WAMessageKey& key,
                                                                      proto::Message_GroupInviteMessage invite) {
  return acceptInviteV4(key, std::move(invite));
}

void CommunitiesSocket::communityToggleEphemeral(const std::string& jid, uint32_t ephemeralExpiration) {
  groupToggleEphemeral(jid, ephemeralExpiration);
}

void CommunitiesSocket::communitySettingUpdate(const std::string& jid, const std::string& setting) {
  groupSettingUpdate(jid, setting);
}

void CommunitiesSocket::communityMemberAddMode(const std::string& jid, const std::string& mode) {
  groupMemberAddMode(jid, mode);
}

void CommunitiesSocket::communityJoinApprovalMode(const std::string& jid, const std::string& mode) {
  communityQuery(jid, "set",
                 {node("membership_approval_mode", {},
                       std::vector<BinaryNode>{node("community_join", {{"state", mode}})})});
}

}  // namespace wa::socket
