#pragma once
#include <string>
#include <vector>

#include "socket/chats.h"
#include "types/contact.h"

namespace wa::socket {

// Socket/groups.ts (makeGroupsSocket). M2d needs metadata for group sends;
// the rest of the groups API arrives with M5.
class GroupsSocket : public ChatsSocket {
 public:
  GroupsSocket(auth::Config cfg, auth::AuthState& auth);
  ~GroupsSocket() override;

  binary::BinaryNode groupQuery(const std::string& jid, const std::string& type,
                                std::vector<binary::BinaryNode> content);
  GroupMetadata groupMetadata(const std::string& jid);
  // 0 turns disappearing messages off.
  void groupToggleEphemeral(const std::string& jid, uint32_t ephemeralExpiration);
};

}  // namespace wa::socket
