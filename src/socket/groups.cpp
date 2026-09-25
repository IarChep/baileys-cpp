#include "socket/groups.h"

#include "binary/jid.h"
#include "binary/node_utils.h"
#include "json.h"
#include "logger.h"
#include "utils/generics.h"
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
}  // namespace

GroupsSocket::GroupsSocket(auth::Config cfg, auth::AuthState& auth) : ChatsSocket(std::move(cfg), auth) {
  onNode("CB:ib,,dirty", [this](const BinaryNode& n) {
    const BinaryNode* dirty = binary::getChild(n, "dirty");
    if (!dirty || binary::attrOr(*dirty, "type") != "groups") return;
    groupFetchAllParticipating();
    cleanDirtyBits("groups");
  });
}

GroupsSocket::~GroupsSocket() { shutdown(); }

BinaryNode GroupsSocket::groupQuery(const std::string& jid, const std::string& type, std::vector<BinaryNode> content) {
  return query(node("iq", {{"type", type}, {"xmlns", "w:g2"}, {"to", jid}}, std::move(content)));
}

GroupMetadata GroupsSocket::groupMetadata(const std::string& jid) {
  return utils::extractGroupMetadata(groupQuery(jid, "get", {node("query", {{"request", "interactive"}})}));
}

std::map<std::string, GroupMetadata> GroupsSocket::groupFetchAllParticipating() {
  const BinaryNode result = query(node(
      "iq", {{"to", "@g.us"}, {"xmlns", "w:g2"}, {"type", "get"}},
      std::vector<BinaryNode>{node("participating", {},
                                   std::vector<BinaryNode>{node("participants"), node("description")})}));
  std::map<std::string, GroupMetadata> data;
  GroupsUpdate update;
  if (const BinaryNode* groups = binary::getChild(result, "groups")) {
    for (const BinaryNode* g : binary::getChildren(*groups, "group")) {
      GroupMetadata meta = utils::extractGroupMetadata(node("result", {}, std::vector<BinaryNode>{*g}));
      if (!data.count(meta.id)) update.updates.push_back(meta);
      data[meta.id] = std::move(meta);
    }
  }
  // Object.values(data): a later duplicate overwrites in place
  for (auto& g : update.updates) g = data[g.id];
  ev.emit(update);
  return data;
}

GroupMetadata GroupsSocket::groupCreate(const std::string& subject, const std::vector<std::string>& participants) {
  const BinaryNode result = groupQuery(
      "@g.us", "set",
      {node("create", {{"subject", subject}, {"key", utils::generateMessageIDV2()}}, participantNodes(participants))});
  return utils::extractGroupMetadata(result);
}

void GroupsSocket::groupLeave(const std::string& id) {
  groupQuery("@g.us", "set", {node("leave", {}, std::vector<BinaryNode>{node("group", {{"id", id}})})});
}

void GroupsSocket::groupUpdateSubject(const std::string& jid, const std::string& subject) {
  groupQuery(jid, "set", {node("subject", {}, utf8(subject))});
}

void GroupsSocket::groupUpdateDescription(const std::string& jid, const std::optional<std::string>& description) {
  const GroupMetadata meta = groupMetadata(jid);
  BinaryNode desc = node("description");
  const bool set = description && !description->empty();
  if (set) desc.attrs["id"] = utils::generateMessageIDV2();
  else desc.attrs["delete"] = "true";
  if (meta.descId && !meta.descId->empty()) desc.attrs["prev"] = *meta.descId;
  if (set) desc.content = std::vector<BinaryNode>{node("body", {}, utf8(*description))};
  groupQuery(jid, "set", {desc});
}

std::vector<GroupParticipantResult> GroupsSocket::groupParticipantsUpdate(const std::string& jid,
                                                                          const std::vector<std::string>& participants,
                                                                          const std::string& action) {
  const BinaryNode result = groupQuery(jid, "set", {node(action, {}, participantNodes(participants))});
  return utils::participantResults(result, action);
}

std::vector<std::map<std::string, std::string>> GroupsSocket::groupRequestParticipantsList(const std::string& jid) {
  return utils::membershipApprovalRequests(groupQuery(jid, "get", {node("membership_approval_requests")}));
}

std::vector<GroupRequestResult> GroupsSocket::groupRequestParticipantsUpdate(const std::string& jid,
                                                                             const std::vector<std::string>& participants,
                                                                             const std::string& action) {
  const BinaryNode result = groupQuery(
      jid, "set",
      {node("membership_requests_action", {}, std::vector<BinaryNode>{node(action, {}, participantNodes(participants))})});
  return utils::membershipRequestResults(result, action);
}

std::optional<std::string> GroupsSocket::groupInviteCode(const std::string& jid) {
  const BinaryNode result = groupQuery(jid, "get", {node("invite")});
  const BinaryNode* invite = binary::getChild(result, "invite");
  return invite ? binary::attr(*invite, "code") : std::nullopt;
}

std::optional<std::string> GroupsSocket::groupRevokeInvite(const std::string& jid) {
  const BinaryNode result = groupQuery(jid, "set", {node("invite")});
  const BinaryNode* invite = binary::getChild(result, "invite");
  return invite ? binary::attr(*invite, "code") : std::nullopt;
}

std::optional<std::string> GroupsSocket::groupAcceptInvite(const std::string& code) {
  const BinaryNode result = groupQuery("@g.us", "set", {node("invite", {{"code", code}})});
  const BinaryNode* group = binary::getChild(result, "group");
  return group ? binary::attr(*group, "jid") : std::nullopt;
}

GroupMetadata GroupsSocket::groupGetInviteInfo(const std::string& code) {
  return utils::extractGroupMetadata(groupQuery("@g.us", "get", {node("invite", {{"code", code}})}));
}

bool GroupsSocket::groupRevokeInviteV4(const std::string& groupJid, const std::string& invitedJid) {
  groupQuery(groupJid, "set",
             {node("revoke", {}, std::vector<BinaryNode>{node("participant", {{"jid", invitedJid}})})});
  return true;  // query throws on an error reply
}

std::optional<std::string> GroupsSocket::groupAcceptInviteV4(const WAMessageKey& key,
                                                             proto::Message_GroupInviteMessage invite) {
  return acceptInviteV4(key, std::move(invite));
}

std::optional<std::string> GroupsSocket::acceptInviteV4(const WAMessageKey& key,
                                                        proto::Message_GroupInviteMessage invite) {
  EventBuffer::Scope buffered(&eventBuffer());  // ev.createBufferedFunction
  const BinaryNode results = groupQuery(invite.groupjid(), "set",
                                        {node("accept", {{"code", invite.invitecode()},
                                                         {"expiration", std::to_string(invite.inviteexpiration())},
                                                         {"admin", key.remoteJid}})});
  // with the full key, mark the invite message expired
  if (!key.id.empty()) {
    invite.set_inviteexpiration(0);
    invite.set_invitecode("");
    WAMessageUpdate u;
    u.key = key;
    *u.update.mutable_message()->mutable_groupinvitemessage() = invite;
    ev.emit(MessagesUpdate{{u}});
  }

  // the group-add stub Baileys generates locally
  const auth::AuthCreds c = creds();
  std::string meJson = "null";
  if (c.me) {  // JSON.stringify(creds.me): id, name, lid
    json::Writer w;
    yyjson_mut_val* m = w.object();
    w.set(m, "id", w.str(c.me->id));
    if (c.me->name) w.set(m, "name", w.str(*c.me->name));
    if (c.me->lid) w.set(m, "lid", w.str(*c.me->lid));
    meJson = w.write(m);
  }
  WAMessage stub;
  stub.key.remoteJid = invite.groupjid();
  stub.key.id = utils::generateMessageIDV2(c.me ? c.me->id : "");
  stub.key.fromMe = false;
  stub.key.participant = key.remoteJid;
  stub.info.set_messagestubtype(proto::WebMessageInfo_StubType_GROUP_PARTICIPANT_ADD);
  stub.info.add_messagestubparameters(meJson);
  stub.info.set_participant(key.remoteJid);
  stub.info.set_messagetimestamp(static_cast<uint64_t>(utils::unixTimestampSeconds()));
  upsertMessage(stub, "notify");

  return binary::attr(results, "from");
}

void GroupsSocket::groupToggleEphemeral(const std::string& jid, uint32_t ephemeralExpiration) {
  groupQuery(jid, "set",
             {ephemeralExpiration ? node("ephemeral", {{"expiration", std::to_string(ephemeralExpiration)}})
                                  : node("not_ephemeral")});
}

void GroupsSocket::groupSettingUpdate(const std::string& jid, const std::string& setting) {
  groupQuery(jid, "set", {node(setting)});
}

void GroupsSocket::groupMemberAddMode(const std::string& jid, const std::string& mode) {
  groupQuery(jid, "set", {BinaryNode{"member_add_mode", {}, mode}});  // string content, as Baileys
}

void GroupsSocket::groupJoinApprovalMode(const std::string& jid, const std::string& mode) {
  groupQuery(jid, "set",
             {node("membership_approval_mode", {}, std::vector<BinaryNode>{node("group_join", {{"state", mode}})})});
}

}  // namespace wa::socket
