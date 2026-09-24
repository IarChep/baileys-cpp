#include "socket/messages_send.h"

#include <set>

#include "binary/jid.h"
#include "binary/node_utils.h"
#include "logger.h"
#include "utils/generics.h"

namespace wa::socket {

using binary::BinaryNode;
using binary::node;
using binary::S_WHATSAPP_NET;

MessagesSendSocket::MessagesSendSocket(auth::Config cfg, auth::AuthState& auth)
    : ChatsSocket(std::move(cfg), auth), userDevicesCache_(std::chrono::minutes(5)) {
  if (config().enableRecentMessageCache) {
    utils::Scheduler sched{
        [this](std::chrono::milliseconds d, std::function<void()> t) { return schedule(d, std::move(t)); },
        [this](uint64_t id) { cancelScheduled(id); }};
    messageRetryManager_ = std::make_unique<utils::MessageRetryManager>(config().maxMsgRetryCount, sched);
  }
}

MessagesSendSocket::~MessagesSendSocket() { shutdown(); }

void MessagesSendSocket::sendReceipt(const std::string& jid, const std::string& participant,
                                     const std::vector<std::string>& messageIds, const std::string& type) {
  if (messageIds.empty()) throw WaError("missing ids in receipt");
  BinaryNode n{"receipt", {{"id", messageIds[0]}}, {}};
  if (type == "read" || type == "read-self") n.attrs["t"] = std::to_string(utils::unixTimestampSeconds());
  if (type == "sender" && (binary::isPnUser(jid) || binary::isLidUser(jid))) {
    n.attrs["recipient"] = jid;
    if (!participant.empty()) n.attrs["to"] = participant;  // undefined attrs are not encoded
  } else {
    n.attrs["to"] = jid;
    if (!participant.empty()) n.attrs["participant"] = participant;
  }
  if (!type.empty()) n.attrs["type"] = type;
  if (messageIds.size() > 1) {
    std::vector<BinaryNode> items;
    for (size_t i = 1; i < messageIds.size(); i++) items.push_back(node("item", {{"id", messageIds[i]}}));
    n.content = std::vector<BinaryNode>{node("list", {}, std::move(items))};
  }
  log::debug("sending receipt for messages " + binary::toString(n));
  sendNode(n);
}

void MessagesSendSocket::sendReceipts(const std::vector<WAMessageKey>& keys, const std::string& type) {
  for (const auto& r : utils::aggregateMessageKeysNotFromMe(keys)) sendReceipt(r.jid, r.participant, r.messageIds, type);
}

void MessagesSendSocket::readMessages(const std::vector<WAMessageKey>& keys) {
  const auto privacy = fetchPrivacySettings();
  auto it = privacy.find("readreceipts");
  sendReceipts(keys, it != privacy.end() && it->second == "all" ? "read" : "read-self");
}

bool MessagesSendSocket::assertSessions(const std::vector<std::string>& jids, bool force) {
  std::vector<std::string> requiringFetch;
  std::set<std::string> seen;
  for (const std::string& jid : jids) {
    if (!seen.insert(jid).second) continue;
    if (!force && signalRepository().validateSession(jid).exists) continue;
    requiringFetch.push_back(jid);
  }
  if (requiringFetch.empty()) return false;

  // LID if mapped, otherwise the original
  std::vector<std::string> wireJids, pns;
  for (const auto& j : requiringFetch)
    if (binary::isLidUser(j) || binary::isHostedLidUser(j)) wireJids.push_back(j);
  for (const auto& j : requiringFetch)
    if (binary::isPnUser(j) || binary::isHostedPnUser(j)) pns.push_back(j);
  for (const auto& m : signalRepository().lidMapping().getLIDsForPNs(pns)) wireJids.push_back(m.lid);

  std::vector<BinaryNode> users;
  for (const auto& j : wireJids) {
    BinaryNode u = node("user", {{"jid", j}});
    if (force) u.attrs["reason"] = "identity";
    users.push_back(std::move(u));
  }
  BinaryNode result = query(node("iq", {{"xmlns", "encrypt"}, {"type", "get"}, {"to", S_WHATSAPP_NET}},
                                 std::vector<BinaryNode>{node("key", {}, std::move(users))}));
  signal::parseAndInjectE2ESessions(result, signalRepository());
  return true;
}

std::string MessagesSendSocket::relayMessage(const std::string& jid, const proto::Message&,
                                             const MessageRelayOptions&) {
  throw WaError("relayMessage is not implemented yet (sending to " + jid + ")", 501);
}

std::string MessagesSendSocket::sendPeerDataOperationMessage(const proto::Message_PeerDataOperationRequestMessage& pdo) {
  const std::optional<auth::Me> me = user();
  if (!me) throw WaError("Not authenticated", 401);
  proto::Message msg;
  auto* pm = msg.mutable_protocolmessage();
  *pm->mutable_peerdataoperationrequestmessage() = pdo;
  pm->set_type(proto::Message_ProtocolMessage_Type_PEER_DATA_OPERATION_REQUEST_MESSAGE);
  MessageRelayOptions opts;
  opts.additionalAttributes = {{"category", "peer"}, {"push_priority", "high_force"}};
  opts.additionalNodes.push_back(node("meta", {{"appdata", "default"}}));
  return relayMessage(binary::jidNormalizedUser(me->id), msg, opts);
}

}  // namespace wa::socket
