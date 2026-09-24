#include "utils/group_metadata.h"

#include "binary/jid.h"
#include "binary/node_utils.h"
#include "wa_error.h"

namespace wa::utils {

using namespace binary;

namespace {
std::optional<std::string> nonEmpty(const BinaryNode& n, const char* key) {
  std::string v = attrOr(n, key);
  if (v.empty()) return std::nullopt;
  return v;
}
std::string statusOf(const BinaryNode& p) {  // p.attrs.error || '200'
  std::string e = attrOr(p, "error");
  return e.empty() ? "200" : e;
}
std::optional<int64_t> num(const BinaryNode& n, const char* key) {
  try {
    return std::stoll(attrOr(n, key));
  } catch (...) {
    return std::nullopt;  // +undefined = NaN
  }
}
}  // namespace

GroupParticipant participantFromNode(const BinaryNode& p) {
  GroupParticipant gp;
  gp.id = attrOr(p, "jid");
  const std::string phone = attrOr(p, "phone_number"), lid = attrOr(p, "lid");
  if (isLidUser(gp.id) && isPnUser(phone)) gp.phoneNumber = phone;
  if (isPnUser(gp.id) && isLidUser(lid)) gp.lid = lid;
  if (auto u = nonEmpty(p, "participant_username")) gp.username = u;
  else if (auto u2 = nonEmpty(p, "username")) gp.username = u2;
  gp.admin = nonEmpty(p, "type");
  return gp;
}

GroupMetadata extractGroupMetadata(const BinaryNode& result) {
  const BinaryNode* group = getChild(result, "group");
  if (!group) {
    if (const BinaryNode* err = getChild(result, "error")) {
      int code = 500;
      try {
        code = std::stoi(attrOr(*err, "code", "500"));
      } catch (...) {
      }
      throw WaError(attrOr(*err, "text", "group metadata query failed"), code);
    }
    throw WaError("Invalid group metadata response: missing <group> node");
  }
  const std::string gid = attrOr(*group, "id");
  if (gid.empty()) throw WaError("Invalid group metadata response: missing group id");

  GroupMetadata m;
  if (const BinaryNode* desc = getChild(*group, "description")) {
    m.desc = getChildString(*desc, "body");
    if (auto p = nonEmpty(*desc, "participant")) m.descOwner = jidNormalizedUser(*p);
    if (auto p = nonEmpty(*desc, "participant_pn")) m.descOwnerPn = jidNormalizedUser(*p);
    m.descOwnerUsername = nonEmpty(*desc, "participant_username");
    m.descTime = num(*desc, "t");
    m.descId = nonEmpty(*desc, "id");
  }
  m.id = gid.find('@') != std::string::npos ? gid : jidEncode(gid, "g.us");
  m.notify = nonEmpty(*group, "notify");
  m.addressingMode = attrOr(*group, "addressing_mode") == "lid" ? "lid" : "pn";
  m.subject = attrOr(*group, "subject");
  m.subjectOwner = nonEmpty(*group, "s_o");
  m.subjectOwnerPn = nonEmpty(*group, "s_o_pn");
  m.subjectOwnerUsername = nonEmpty(*group, "s_o_username");
  m.subjectTime = num(*group, "s_t");
  const auto participants = getChildren(*group, "participant");
  m.size = attr(*group, "size") ? static_cast<int>(num(*group, "size").value_or(0))
                                : static_cast<int>(participants.size());
  m.creation = num(*group, "creation");
  if (auto c = nonEmpty(*group, "creator")) m.owner = jidNormalizedUser(*c);
  if (auto c = nonEmpty(*group, "creator_pn")) m.ownerPn = jidNormalizedUser(*c);
  m.ownerUsername = nonEmpty(*group, "creator_username");
  m.ownerCountryCode = nonEmpty(*group, "creator_country_code");
  if (const BinaryNode* lp = getChild(*group, "linked_parent")) m.linkedParent = nonEmpty(*lp, "jid");
  m.restrict = getChild(*group, "locked") != nullptr;
  m.announce = getChild(*group, "announcement") != nullptr;
  m.isCommunity = getChild(*group, "parent") != nullptr;
  m.isCommunityAnnounce = getChild(*group, "default_sub_group") != nullptr;
  m.joinApprovalMode = getChild(*group, "membership_approval_mode") != nullptr;
  m.memberAddMode = getChildString(*group, "member_add_mode").value_or("") == "all_member_add";
  for (const BinaryNode* p : participants) m.participants.push_back(participantFromNode(*p));
  if (const BinaryNode* eph = getChild(*group, "ephemeral")) m.ephemeralDuration = num(*eph, "expiration");
  return m;
}

GroupMetadata extractCommunityMetadata(const BinaryNode& result) {
  const BinaryNode* community = getChild(result, "community");
  if (!community) throw WaError("Invalid community metadata response: missing <community> node");
  GroupMetadata m;
  if (const BinaryNode* desc = getChild(*community, "description")) {
    m.desc = getChildString(*desc, "body");
    m.descId = nonEmpty(*desc, "id");
  }
  const std::string cid = attrOr(*community, "id");
  m.id = cid.find('@') != std::string::npos ? cid : jidEncode(cid, "g.us");
  m.subject = attrOr(*community, "subject");
  m.subjectOwner = nonEmpty(*community, "s_o");
  m.subjectTime = num(*community, "s_t").value_or(0);
  const auto participants = getChildren(*community, "participant");
  m.size = static_cast<int>(participants.size());
  m.creation = num(*community, "creation").value_or(0);
  if (auto c = nonEmpty(*community, "creator")) m.owner = jidNormalizedUser(*c);
  if (const BinaryNode* lp = getChild(*community, "linked_parent")) m.linkedParent = nonEmpty(*lp, "jid");
  m.restrict = getChild(*community, "locked") != nullptr;
  m.announce = getChild(*community, "announcement") != nullptr;
  m.isCommunity = getChild(*community, "parent") != nullptr;
  m.isCommunityAnnounce = getChild(*community, "default_sub_community") != nullptr;
  m.joinApprovalMode = getChild(*community, "membership_approval_mode") != nullptr;
  m.memberAddMode = getChildString(*community, "member_add_mode").value_or("") == "all_member_add";
  for (const BinaryNode* p : participants) {
    GroupParticipant gp;  // Baileys fills only id + admin here
    gp.id = attrOr(*p, "jid");
    gp.admin = nonEmpty(*p, "type");
    m.participants.push_back(gp);
  }
  if (const BinaryNode* eph = getChild(*community, "ephemeral")) m.ephemeralDuration = num(*eph, "expiration");
  m.addressingMode = getChildString(*community, "addressing_mode");
  return m;
}

std::vector<GroupParticipantResult> participantResults(const BinaryNode& result, const std::string& action) {
  std::vector<GroupParticipantResult> out;
  const BinaryNode* n = getChild(result, action);
  if (!n) return out;
  for (const BinaryNode* p : getChildren(*n, "participant"))
    out.push_back({statusOf(*p), attrOr(*p, "jid"), *p});
  return out;
}

std::vector<GroupRequestResult> membershipRequestResults(const BinaryNode& result, const std::string& action) {
  std::vector<GroupRequestResult> out;
  const BinaryNode* n = getChild(result, "membership_requests_action");
  const BinaryNode* a = n ? getChild(*n, action) : nullptr;
  if (!a) return out;
  for (const BinaryNode* p : getChildren(*a, "participant")) out.push_back({statusOf(*p), attrOr(*p, "jid")});
  return out;
}

std::vector<std::map<std::string, std::string>> membershipApprovalRequests(const BinaryNode& result) {
  std::vector<std::map<std::string, std::string>> out;
  const BinaryNode* n = getChild(result, "membership_approval_requests");
  if (!n) return out;
  for (const BinaryNode* r : getChildren(*n, "membership_approval_request"))
    out.emplace_back(r->attrs.begin(), r->attrs.end());
  return out;
}

}  // namespace wa::utils
