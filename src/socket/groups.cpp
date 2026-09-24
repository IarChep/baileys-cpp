#include "socket/groups.h"

#include "binary/node_utils.h"
#include "utils/group_metadata.h"

namespace wa::socket {

using binary::BinaryNode;
using binary::node;

GroupsSocket::GroupsSocket(auth::Config cfg, auth::AuthState& auth) : ChatsSocket(std::move(cfg), auth) {}

GroupsSocket::~GroupsSocket() { shutdown(); }

BinaryNode GroupsSocket::groupQuery(const std::string& jid, const std::string& type, std::vector<BinaryNode> content) {
  return query(node("iq", {{"type", type}, {"xmlns", "w:g2"}, {"to", jid}}, std::move(content)));
}

GroupMetadata GroupsSocket::groupMetadata(const std::string& jid) {
  return utils::extractGroupMetadata(groupQuery(jid, "get", {node("query", {{"request", "interactive"}})}));
}

void GroupsSocket::groupToggleEphemeral(const std::string& jid, uint32_t ephemeralExpiration) {
  groupQuery(jid, "set",
             {ephemeralExpiration ? node("ephemeral", {{"expiration", std::to_string(ephemeralExpiration)}})
                                  : node("not_ephemeral")});
}

}  // namespace wa::socket
