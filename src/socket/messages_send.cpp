#include "socket/messages_send.h"

#include <set>
#include <utility>

#include "auth/validate_connection.h"
#include "binary/jid.h"
#include "binary/node_utils.h"
#include "common.h"
#include "json.h"
#include "logger.h"
#include "utils/generics.h"
#include "utils/http.h"
#include "utils/link_preview.h"
#include "utils/tc_token.h"

namespace wa::socket {

using binary::BinaryNode;
using binary::kSWhatsAppNet;
using binary::node;
using namespace binary;  // jid helpers

namespace {

std::string toStr(const Bytes& b) { return std::string(b.begin(), b.end()); }

// 'sender-key-memory' value: {deviceJid: true}
std::map<std::string, bool> decodeSenderKeyMemory(const std::optional<std::string>& v) {
  std::map<std::string, bool> out;
  if (!v) return out;
  try {
    json::Doc d(*v);
    json::forEachMember(d.root(), [&](std::string_view k, yyjson_val* val) {
      out[std::string(k)] = yyjson_is_bool(val) && yyjson_get_bool(val);
    });
  } catch (const std::exception& e) {  // unreadable = none recorded
    log::debug(std::string("sender-key memory unreadable: ") + e.what());
  }
  return out;
}

std::string encodeSenderKeyMemory(const std::map<std::string, bool>& m) {
  json::Writer w;
  auto* o = w.object();
  for (const auto& [k, v] : m) w.set(o, k, w.boolean(v));
  return w.write(o);
}

bool isJidBot(const std::string& jid) {
  const std::string user = jid.substr(0, jid.find('@'));
  auto digits = [&](size_t from) {
    for (size_t i = from; i < user.size(); i++)
      if (!std::isdigit(static_cast<unsigned char>(user[i]))) return false;
    return true;
  };
  const bool match = (user.size() == 11 && user.rfind("1313555", 0) == 0 && digits(7)) ||
                     (user.size() == 11 && user.rfind("131655500", 0) == 0 && digits(9));
  return match && jid.size() >= 5 && jid.compare(jid.size() - 5, 5, "@c.us") == 0;
}
}  // namespace

std::vector<FullJid> extractDeviceJids(const std::vector<USyncResultItem>& result, const std::string& myJid,
                                       const std::string& myLid, bool excludeZeroDevices) {
  const FullJid me = jidDecode(myJid);
  // creds.me.lid may come without a device (`<success lid=..>`); compare users
  const std::string myLidUser = myLid.empty() ? "" : jidDecode(myLid).user;
  std::vector<FullJid> extracted;
  for (const USyncResultItem& item : result) {
    if (!item.devices) continue;
    const FullJid decoded = jidDecode(item.id);
    int domainType = decoded.domainType;
    for (const DeviceListData& d : item.devices->deviceList) {
      const int device = static_cast<int>(d.id);
      if ((!excludeZeroDevices || device != 0) &&
          ((me.user != decoded.user && myLidUser != decoded.user) || me.device != device) &&
          (device == 0 || d.keyIndex)) {
        if (d.isHosted) domainType = domainType == kLid ? kHostedLid : kHosted;
        FullJid j;
        j.user = decoded.user;
        j.device = device;
        j.hasDevice = true;
        j.domainType = domainType;
        j.server = (domainType == kLid || domainType == kHosted || domainType == kHostedLid)
                       ? serverFromDomainType(domainType)
                       : decoded.server;
        extracted.push_back(j);
      }
    }
  }
  return extracted;
}

MessagesSendSocket::MessagesSendSocket(auth::Config cfg, auth::AuthState& auth)
    : NewsletterSocket(std::move(cfg), auth),
      userDevicesCache_(config().userDevicesCache
                            ? config().userDevicesCache
                            : utils::makeMemoryCacheStore<std::vector<JidWithDevice>>(utils::kUserDevicesTtl)) {
  if (config().enableRecentMessageCache) {
    utils::Scheduler sched{
        [this](std::chrono::milliseconds d, std::function<void()> t) { return schedule(d, std::move(t)); },
        [this](uint64_t id) { cancelScheduled(id); }};
    messageRetryManager_ = std::make_unique<utils::MessageRetryManager>(config().maxMsgRetryCount, sched);
  }
  ev.on<ConnectionUpdate>([this](const ConnectionUpdate& u) {
    if (u.connection == "close" && messageRetryManager_) messageRetryManager_->clear();
  });
}

MessagesSendSocket::~MessagesSendSocket() { shutdown(); }

// ============================================================== receipts

void MessagesSendSocket::sendReceipt(const std::string& jid, const std::string& participant,
                                     const std::vector<std::string>& messageIds, const std::string& type) {
  if (messageIds.empty()) throw WaError("missing ids in receipt");
  BinaryNode n{"receipt", {{"id", messageIds[0]}}, {}};
  if (type == "read" || type == "read-self") n.attrs["t"] = std::to_string(utils::unixTimestampSeconds());
  if (type == "sender" && (isPnUser(jid) || isLidUser(jid))) {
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
  for (const auto& r : utils::aggregateMessageKeysNotFromMe(keys))
    sendReceipt(r.jid, r.participant, r.messageIds, type);
}

void MessagesSendSocket::readMessages(const std::vector<WAMessageKey>& keys) {
  const auto privacy = fetchPrivacySettings();
  auto it = privacy.find("readreceipts");
  sendReceipts(keys, it != privacy.end() && it->second == "all" ? "read" : "read-self");
}

// ============================================================== devices & sessions

std::vector<DeviceWithJid> MessagesSendSocket::getUSyncDevices(const std::vector<std::string>& jids, bool useCache,
                                                               bool ignoreZeroDevices) {
  std::vector<DeviceWithJid> results;
  std::vector<std::pair<std::string, std::string>> withUser;  // normalized jid, user
  for (const std::string& jid : jids) {
    const FullJid d = jidDecode(jid);
    if (d.hasDevice && !d.user.empty()) {
      DeviceWithJid x;
      x.user = d.user;
      x.device = d.device;
      x.jid = jid;
      results.push_back(x);
      continue;
    }
    withUser.emplace_back(jidNormalizedUser(jid), d.user);
  }

  std::vector<std::string> toFetch;
  for (const auto& [jid, u] : withUser) {
    if (useCache) {
      if (auto devices = userDevicesCache_->get(u)) {
        for (const JidWithDevice& d : *devices) {
          DeviceWithJid x;
          static_cast<JidWithDevice&>(x) = d;
          x.jid = jidEncode(d.user, d.server, d.device);
          results.push_back(x);
        }
        continue;
      }
    }
    toFetch.push_back(jid);
  }
  if (toFetch.empty()) return results;

  std::set<std::string> requestedLidUsers;
  for (const auto& jid : toFetch)
    if (isLidUser(jid) || isHostedLidUser(jid)) requestedLidUsers.insert(jidDecode(jid).user);

  USyncQuery q;
  q.withContext("message").withDeviceProtocol().withLIDProtocol();
  for (const auto& jid : toFetch) q.withUser(USyncUser().withId(jid));
  const auto result = executeUSyncQuery(q);
  if (!result) return results;

  std::vector<signal::LIDMapping> lidResults;
  for (const auto& item : result->list)
    if (item.lid && !item.lid->empty()) lidResults.push_back({item.id, *item.lid});
  if (!lidResults.empty()) {
    signalRepository().lidMapping().storeLIDPNMappings(lidResults);
    try {
      std::vector<std::string> lids;
      for (const auto& m : lidResults) lids.push_back(m.lid);
      assertSessions(lids, true);
    } catch (const std::exception& e) {
      log::warn(std::string("failed to assert sessions for newly mapped LIDs: ") + e.what());
    }
  }

  const auto me = user();
  const auto extracted =
      extractDeviceJids(result->list, me ? me->id : "", me ? me->lid.value_or("") : "", ignoreZeroDevices);
  std::map<std::string, std::vector<JidWithDevice>> deviceMap;
  std::vector<std::string> order;
  for (const FullJid& d : extracted) {
    if (!deviceMap.count(d.user)) order.push_back(d.user);
    deviceMap[d.user].push_back({d.user, d.device, d.server});
  }
  for (const std::string& u : order) {
    for (const JidWithDevice& d : deviceMap[u]) {
      DeviceWithJid x;
      static_cast<JidWithDevice&>(x) = d;
      x.jid = jidEncode(requestedLidUsers.count(u) ? u : d.user, d.server, d.device);
      results.push_back(x);
    }
  }
  {
    std::lock_guard<std::mutex> lk(devicesMtx_);
    for (const auto& [u, devices] : deviceMap) userDevicesCache_->set(u, devices);
  }
  try {
    for (const auto& [u, devices] : deviceMap) {
      std::vector<std::string> ids;
      for (const auto& d : devices) ids.push_back(std::to_string(d.device));
      if (!ids.empty()) keys().setOne(auth::KeyType::DeviceList, u, auth::encodeStringArray(ids));
    }
  } catch (const std::exception& e) {
    log::warn(std::string("failed to store user device lists: ") + e.what());
  }
  return results;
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
    if (isLidUser(j) || isHostedLidUser(j)) wireJids.push_back(j);
  for (const auto& j : requiringFetch)
    if (isPnUser(j) || isHostedPnUser(j)) pns.push_back(j);
  for (const auto& m : signalRepository().lidMapping().getLIDsForPNs(pns)) wireJids.push_back(m.lid);

  std::vector<BinaryNode> users;
  for (const auto& j : wireJids) {
    BinaryNode u = node("user", {{"jid", j}});
    if (force) u.attrs["reason"] = "identity";
    users.push_back(std::move(u));
  }
  BinaryNode result = query(node("iq", {{"xmlns", "encrypt"}, {"type", "get"}, {"to", kSWhatsAppNet}},
                                 std::vector<BinaryNode>{node("key", {}, std::move(users))}));
  signal::parseAndInjectE2ESessions(result, signalRepository());
  return true;
}

// ============================================================== relay

proto::Message MessagesSendSocket::patchMessage(const proto::Message& msg, const std::vector<std::string>& jids) {
  return config().patchMessageBeforeSending ? config().patchMessageBeforeSending(msg, jids) : msg;
}

MessagesSendSocket::ParticipantNodes MessagesSendSocket::createParticipantNodes(
    const std::vector<std::string>& recipientJids, const proto::Message& message,
    const std::map<std::string, std::string>& extraAttrs, const proto::Message* dsmMessage) {
  ParticipantNodes out;
  if (recipientJids.empty()) return out;
  const proto::Message patched = patchMessage(message, recipientJids);
  const auto me = user();
  const std::string meId = me ? me->id : "";
  const std::string meLid = me ? me->lid.value_or("") : "";
  const std::string meLidUser = meLid.empty() ? "" : jidDecode(meLid).user;

  for (const std::string& jid : recipientJids) {
    try {
      const proto::Message* toEncrypt = &patched;
      if (dsmMessage) {
        const std::string targetUser = jidDecode(jid).user;
        const bool isOwnUser = targetUser == jidDecode(meId).user || (!meLidUser.empty() && targetUser == meLidUser);
        const bool isExactSenderDevice = isOwnUser && jidDecode(jid).device == jidDecode(meId).device;
        if (isOwnUser && !isExactSenderDevice) toEncrypt = dsmMessage;
      }
      const auto enc = signalRepository().encryptMessage(jid, utils::encodeWAMessage(*toEncrypt));
      if (enc.type == "pkmsg") out.shouldIncludeDeviceIdentity = true;
      BinaryNode encNode{"enc", {{"v", "2"}, {"type", enc.type}}, enc.ciphertext};
      for (const auto& [k, v] : extraAttrs) encNode.attrs[k] = v;
      out.nodes.push_back(node("to", {{"jid", jid}}, std::vector<BinaryNode>{std::move(encNode)}));
    } catch (const std::exception& e) {
      log::error("Failed to encrypt for recipient " + jid + ": " + e.what());
    }
  }
  if (out.nodes.empty()) throw WaError("All encryptions failed", 500);
  return out;
}

std::string MessagesSendSocket::relayMessage(const std::string& jid, const proto::Message& message,
                                             MessageRelayOptions opts) {
  const auto me = user();
  if (!me || me->id.empty()) throw WaError("Not authenticated", 401);
  const std::string meId = me->id;
  const std::string meLid = me->lid.value_or("");
  const bool isRetryResend = opts.participant.has_value();
  bool shouldIncludeDeviceIdentity = isRetryResend;
  const std::string statusJid = "status@broadcast";

  const FullJid decodedJid = jidDecode(jid);
  const std::string& targetUser = decodedJid.user;
  const bool isGroup = decodedJid.server == "g.us";
  const bool isStatus = jid == statusJid;
  const bool isLid = decodedJid.server == "lid";
  const bool isNewsletter = decodedJid.server == "newsletter";
  const bool isGroupOrStatus = isGroup || isStatus;

  const std::string msgId = !opts.messageId.empty() ? opts.messageId : utils::generateMessageIDV2(meId);
  const bool useCachedGroupMetadata = opts.useCachedGroupMetadata && !isStatus;
  auto& attrs = opts.additionalAttributes;
  const bool isPeerCategory = attrs.count("category") && attrs.at("category") == "peer";

  std::vector<BinaryNode> participants;
  const std::string destinationJid = !isStatus ? jid : statusJid;
  std::vector<BinaryNode> content;
  std::vector<DeviceWithJid> devices;
  std::optional<proto::Message> reportingMessage;

  proto::Message meMsg;
  meMsg.mutable_devicesentmessage()->set_destinationjid(destinationJid);
  *meMsg.mutable_devicesentmessage()->mutable_message() = message;
  if (message.has_messagecontextinfo()) *meMsg.mutable_messagecontextinfo() = message.messagecontextinfo();

  std::map<std::string, std::string> extraAttrs;

  if (opts.participant) {
    if (!isGroup && !isStatus) attrs["device_fanout"] = "false";
    const FullJid p = jidDecode(opts.participant->first);
    DeviceWithJid d;
    d.user = p.user;
    d.device = p.device;
    d.jid = opts.participant->first;
    devices.push_back(d);
  }

  keys().transaction(
      [&]() {
        const std::string mediaType = utils::getMediaType(message);
        if (!mediaType.empty()) extraAttrs["mediatype"] = mediaType;

        if (isNewsletter) {
          const proto::Message patched = patchMessage(message, {});
          const std::string bytes = patched.SerializeAsString();  // encodeNewsletterMessage
          BinaryNode stanza{"message", {{"to", jid}, {"id", msgId}, {"type", utils::getMessageType(message)}}, {}};
          for (const auto& [k, v] : attrs) stanza.attrs[k] = v;
          stanza.content = std::vector<BinaryNode>{node("plaintext", {}, Bytes(bytes.begin(), bytes.end()))};
          sendNode(stanza);
          return;
        }

        const proto::Message* normalized = utils::normalizeMessageContent(&message);
        if (normalized && (normalized->has_pininchatmessage() || normalized->has_reactionmessage()))
          extraAttrs["decrypt-fail"] = "hide";

        if (isGroupOrStatus && !isRetryResend) {
          std::optional<GroupMetadata> groupData;
          if (useCachedGroupMetadata && config().cachedGroupMetadata) groupData = config().cachedGroupMetadata(jid);
          if (!groupData && !isStatus) groupData = groupMetadata(jid);
          std::map<std::string, bool> senderKeyMap;
          if (!opts.participant && !isStatus)
            senderKeyMap = decodeSenderKeyMemory(keys().getOne(auth::KeyType::SenderKeyMemory, jid));

          std::vector<std::string> participantsList;
          if (groupData)
            for (const auto& p : groupData->participants) participantsList.push_back(p.id);
          if (groupData && groupData->ephemeralDuration && *groupData->ephemeralDuration > 0)
            attrs["expiration"] = std::to_string(*groupData->ephemeralDuration);
          if (isStatus)
            participantsList.insert(participantsList.end(), opts.statusJidList.begin(), opts.statusJidList.end());

          const auto additional = getUSyncDevices(participantsList, opts.useUserDevicesCache, false);
          devices.insert(devices.end(), additional.begin(), additional.end());
          if (isGroup)
            attrs["addressing_mode"] = groupData && groupData->addressingMode ? *groupData->addressingMode : "lid";

          const proto::Message patched = patchMessage(message, {});
          const Bytes bytes = utils::encodeWAMessage(patched);
          reportingMessage = patched;
          const std::string groupAddressingMode =
              attrs.count("addressing_mode")
                  ? attrs["addressing_mode"]
                  : (groupData && groupData->addressingMode ? *groupData->addressingMode : "lid");
          const std::string groupSenderIdentity = groupAddressingMode == "lid" && !meLid.empty() ? meLid : meId;
          const auto genc = signalRepository().encryptGroupMessage(destinationJid, groupSenderIdentity, bytes);

          std::vector<std::string> senderKeyRecipients;
          for (const DeviceWithJid& d : devices) {
            const bool hasKey = senderKeyMap.count(d.jid) && senderKeyMap[d.jid];
            if ((!hasKey || opts.participant) && !isHostedLidUser(d.jid) && !isHostedPnUser(d.jid) && d.device != 99) {
              senderKeyRecipients.push_back(d.jid);
              senderKeyMap[d.jid] = true;
            }
          }
          if (!senderKeyRecipients.empty()) {
            proto::Message senderKeyMsg;
            senderKeyMsg.mutable_senderkeydistributionmessage()->set_axolotlsenderkeydistributionmessage(
                toStr(genc.senderKeyDistributionMessage));
            senderKeyMsg.mutable_senderkeydistributionmessage()->set_groupid(destinationJid);
            assertSessions(senderKeyRecipients);
            ParticipantNodes r = createParticipantNodes(senderKeyRecipients, senderKeyMsg, extraAttrs);
            shouldIncludeDeviceIdentity = shouldIncludeDeviceIdentity || r.shouldIncludeDeviceIdentity;
            participants.insert(participants.end(), r.nodes.begin(), r.nodes.end());
          }
          BinaryNode skmsg{"enc", {{"v", "2"}, {"type", "skmsg"}}, genc.ciphertext};
          for (const auto& [k, v] : extraAttrs) skmsg.attrs[k] = v;
          content.push_back(std::move(skmsg));
          keys().setOne(auth::KeyType::SenderKeyMemory, jid, encodeSenderKeyMemory(senderKeyMap));
        } else {
          const std::string ownId = isLid && !meLid.empty() ? meLid : meId;
          const std::string ownUser = jidDecode(ownId).user;
          if (!opts.participant) reportingMessage = patchMessage(message, {jid});

          if (!isRetryResend) {
            const std::string targetServer = isLid ? "lid" : "s.whatsapp.net";
            devices.push_back(DeviceWithJid{{targetUser, 0, targetServer}, jidEncode(targetUser, targetServer, 0)});
            if (targetUser != ownUser) {
              const std::string ownForAddressing =
                  isLid && !meLid.empty() ? jidDecode(meLid).user : jidDecode(meId).user;
              devices.push_back(
                  DeviceWithJid{{ownForAddressing, 0, targetServer}, jidEncode(ownForAddressing, targetServer, 0)});
            }
            if (!isPeerCategory) {
              devices.clear();
              const std::string senderIdentity = isLid && !meLid.empty()
                                                     ? jidEncode(jidDecode(meLid).user, "lid")
                                                     : jidEncode(jidDecode(meId).user, "s.whatsapp.net");
              const auto sessionDevices = getUSyncDevices({senderIdentity, jid}, true, false);
              devices.insert(devices.end(), sessionDevices.begin(), sessionDevices.end());
            }
          }

          std::vector<std::string> allRecipients, meRecipients, otherRecipients;
          const std::string mePnUser = jidDecode(meId).user;
          const int myDevice = jidDecode(meId).device;
          const std::string meLidUser = meLid.empty() ? "" : jidDecode(meLid).user;
          for (const DeviceWithJid& d : devices) {
            const bool isMe = d.user == mePnUser || (!meLidUser.empty() && d.user == meLidUser);
            // never encrypt to the device we are sending from (PN or LID form;
            // me.lid may lack the device, so compare user + device)
            if (isMe && jidDecode(d.jid).device == myDevice) continue;
            (isMe ? meRecipients : otherRecipients).push_back(d.jid);
            allRecipients.push_back(d.jid);
          }
          assertSessions(allRecipients);

          ParticipantNodes meNodes =
              meRecipients.empty() ? ParticipantNodes{} : createParticipantNodes(meRecipients, meMsg, extraAttrs);
          ParticipantNodes otherNodes = otherRecipients.empty()
                                            ? ParticipantNodes{}
                                            : createParticipantNodes(otherRecipients, message, extraAttrs, &meMsg);
          participants.insert(participants.end(), meNodes.nodes.begin(), meNodes.nodes.end());
          participants.insert(participants.end(), otherNodes.nodes.begin(), otherNodes.nodes.end());
          if (!meRecipients.empty() || !otherRecipients.empty()) {
            std::vector<std::string> all = meRecipients;
            all.insert(all.end(), otherRecipients.begin(), otherRecipients.end());
            extraAttrs["phash"] = utils::generateParticipantHashV2(all);
          }
          shouldIncludeDeviceIdentity = shouldIncludeDeviceIdentity || meNodes.shouldIncludeDeviceIdentity ||
                                        otherNodes.shouldIncludeDeviceIdentity;
        }

        if (isRetryResend) {
          const std::string& pjid = opts.participant->first;
          const bool isParticipantLid = isLidUser(pjid);
          const std::string meForParticipant = isParticipantLid ? meLid : meId;
          const bool isMe = !meForParticipant.empty() && areJidsSameUser(pjid, meForParticipant);
          proto::Message toSend = message;
          if (isGroupOrStatus) {
            std::string groupSenderIdentity;
            if (!meLid.empty() && signalRepository().hasSenderKey(destinationJid, meLid)) groupSenderIdentity = meLid;
            else if (signalRepository().hasSenderKey(destinationJid, meId)) groupSenderIdentity = meId;
            if (!groupSenderIdentity.empty()) {
              try {
                const Bytes skdm =
                    signalRepository().getSenderKeyDistributionMessage(destinationJid, groupSenderIdentity);
                toSend.mutable_senderkeydistributionmessage()->set_groupid(destinationJid);
                toSend.mutable_senderkeydistributionmessage()->set_axolotlsenderkeydistributionmessage(toStr(skdm));
              } catch (const std::exception& e) {
                log::warn(std::string("failed to build SKDM for retry, sending without it: ") + e.what());
              }
            }
          }
          Bytes encoded;
          if (isMe) {
            proto::Message dsm;
            dsm.mutable_devicesentmessage()->set_destinationjid(destinationJid);
            *dsm.mutable_devicesentmessage()->mutable_message() = toSend;
            encoded = utils::encodeWAMessage(dsm);
          } else {
            encoded = utils::encodeWAMessage(toSend);
          }
          const auto enc = signalRepository().encryptMessage(pjid, encoded);
          content.push_back(
              BinaryNode{"enc",
                         {{"v", "2"}, {"type", enc.type}, {"count", std::to_string(opts.participant->second)}},
                         enc.ciphertext});
        }

        if (!participants.empty()) {
          if (isPeerCategory) {
            const auto& kids = binary::getAllChildren(participants[0]);
            if (!kids.empty()) content.push_back(kids[0]);  // push only enc
          } else {
            content.push_back(node("participants", {}, participants));
          }
        }

        BinaryNode stanza{
            "message", {{"id", msgId}, {"to", destinationJid}, {"type", utils::getMessageType(message)}}, {}};
        for (const auto& [k, v] : attrs) stanza.attrs[k] = v;

        // an explicit participant (retry receipt): only that device gets it
        if (opts.participant) {
          const std::string& pjid = opts.participant->first;
          if (isJidGroup(destinationJid)) {
            stanza.attrs["to"] = destinationJid;
            stanza.attrs["participant"] = pjid;
          } else if (areJidsSameUser(pjid, meId)) {
            stanza.attrs["to"] = pjid;
            stanza.attrs["recipient"] = destinationJid;
          } else {
            stanza.attrs["to"] = pjid;
          }
        } else {
          stanza.attrs["to"] = destinationJid;
        }

        if (shouldIncludeDeviceIdentity) {
          proto::ADVSignedDeviceIdentity account;
          const auto c = creds();
          if (c.account && !account.ParseFromArray(c.account->data(), static_cast<int>(c.account->size())))
            log::warn("creds.account is not a valid ADVSignedDeviceIdentity");
          content.push_back(node("device-identity", {}, auth::encodeSignedDeviceIdentity(account, true)));
        }

        if (!isNewsletter && !isRetryResend && reportingMessage &&
            !reportingMessage->messagecontextinfo().messagesecret().empty() &&
            utils::shouldIncludeReportingToken(*reportingMessage)) {
          try {
            WAMessageKey reportingKey;
            reportingKey.id = msgId;
            reportingKey.fromMe = true;
            reportingKey.remoteJid = destinationJid;
            if (auto tokenNode = utils::getMessageReportingToken(utils::encodeWAMessage(*reportingMessage),
                                                                 *reportingMessage, reportingKey))
              content.push_back(*tokenNode);
          } catch (const std::exception& e) {
            log::warn(std::string("failed to attach reporting token: ") + e.what());
          }
        }

        // WA Web never attaches tctoken to peer (AppStateSync) messages
        const bool isPeerMessage = isPeerCategory;
        const bool is1on1Send = !isGroup && !isRetryResend && !isStatus && !isNewsletter && !isPeerMessage;
        std::string tcTokenJid = destinationJid;
        std::optional<utils::TcTokenEntry> existing;
        if (is1on1Send) {
          tcTokenJid = utils::resolveTcTokenJid(destinationJid, signalRepository().lidMapping());
          if (auto raw = keys().getOne(auth::KeyType::TcToken, tcTokenJid)) {
            try {
              existing = utils::decodeTcToken(*raw);
            } catch (const std::exception& e) {
              log::debug("tc-token of " + tcTokenJid + " unreadable: " + e.what());
            }
          }
        }
        Bytes tcToken = existing ? existing->token : Bytes{};
        if (!tcToken.empty() && utils::isTcTokenExpired(existing->timestamp)) {
          tcToken.clear();
          std::optional<std::string> cleared;
          if (existing->senderTimestamp) cleared = utils::encodeTcToken({{}, std::nullopt, existing->senderTimestamp});
          try {
            keys().setOne(auth::KeyType::TcToken, tcTokenJid, cleared);
          } catch (const std::exception& e) {
            log::debug("expired tc-token of " + tcTokenJid + " not cleared: " + e.what());
          }
        }
        if (!tcToken.empty() && serverProps().privacyTokenOn1to1) content.push_back(node("tctoken", {}, tcToken));

        content.insert(content.end(), opts.additionalNodes.begin(), opts.additionalNodes.end());
        stanza.content = std::move(content);
        log::debug("sending message " + msgId + " to " + std::to_string(participants.size()) + " devices");
        sendNode(stanza);

        // issue our token to the contact after the send (fire and forget)
        const bool isProtocolMsg = normalized && normalized->has_protocolmessage();
        const bool isBotOrPSA =
            destinationJid == binary::kPsaWid || isJidBot(destinationJid) || isJidMetaAI(destinationJid);
        if (is1on1Send && !isProtocolMsg && !isBotOrPSA &&
            utils::shouldSendNewTcToken(existing ? existing->senderTimestamp : std::nullopt)) {
          std::lock_guard<std::mutex> lk(tcMtx_);
          if (inFlightTcTokenIssuance_.insert(tcTokenJid).second)
            post([this, destinationJid, tcTokenJid]() { issueTcTokenAfterSend(destinationJid, tcTokenJid); });
        }

        if (messageRetryManager_ && !opts.participant)
          messageRetryManager_->addRecentMessage(destinationJid, msgId, message);
      },
      meId);
  return msgId;
}

void MessagesSendSocket::issueTcTokenAfterSend(const std::string& destinationJid, const std::string& tcTokenJid) {
  try {
    const int64_t issueTimestamp = utils::unixTimestampSeconds();
    const std::string issueJid = utils::resolveIssuanceJid(destinationJid, serverProps().lidTrustedTokenIssueToLid,
                                                           signalRepository().lidMapping());
    const BinaryNode result = issuePrivacyTokens({issueJid}, issueTimestamp);
    utils::storeTcTokensFromIqResult(result, tcTokenJid, keys(), signalRepository().lidMapping());
    utils::TcTokenEntry entry;
    if (auto raw = keys().getOne(auth::KeyType::TcToken, tcTokenJid)) entry = utils::decodeTcToken(*raw);
    entry.senderTimestamp = issueTimestamp;
    keys().setOne(auth::KeyType::TcToken, tcTokenJid, utils::encodeTcToken(entry));
    keys().setOne(auth::KeyType::TcToken, utils::kTcTokenIndexKey,
                  utils::buildMergedTcTokenIndexWrite(keys(), {tcTokenJid}));
  } catch (const std::exception& e) {
    log::debug("fire-and-forget tctoken issuance failed for " + destinationJid + ": " + e.what());
  }
  std::lock_guard<std::mutex> lk(tcMtx_);
  inFlightTcTokenIssuance_.erase(tcTokenJid);
}

BinaryNode MessagesSendSocket::issuePrivacyTokens(const std::vector<std::string>& jids,
                                                  std::optional<int64_t> timestamp) {
  const std::string t = std::to_string(timestamp.value_or(utils::unixTimestampSeconds()));
  std::vector<BinaryNode> tokens;
  for (const auto& j : jids)
    tokens.push_back(node("token", {{"jid", jidNormalizedUser(j)}, {"t", t}, {"type", "trusted_contact"}}));
  return query(node("iq", {{"to", kSWhatsAppNet}, {"type", "set"}, {"xmlns", "privacy"}},
                    std::vector<BinaryNode>{node("tokens", {}, std::move(tokens))}));
}

std::string MessagesSendSocket::sendPeerDataOperationMessage(
    const proto::Message_PeerDataOperationRequestMessage& pdo) {
  const std::optional<auth::Me> me = user();
  if (!me) throw WaError("Not authenticated", 401);
  proto::Message msg;
  auto* pm = msg.mutable_protocolmessage();
  *pm->mutable_peerdataoperationrequestmessage() = pdo;
  pm->set_type(proto::Message_ProtocolMessage_Type_PEER_DATA_OPERATION_REQUEST_MESSAGE);
  MessageRelayOptions opts;
  opts.additionalAttributes = {{"category", "peer"}, {"push_priority", "high_force"}};
  opts.additionalNodes.push_back(node("meta", {{"appdata", "default"}}));
  return relayMessage(jidNormalizedUser(me->id), msg, opts);
}

std::string MessagesSendSocket::updateMemberLabel(const std::string& jid, const std::string& memberLabel) {
  proto::Message msg;
  auto* pm = msg.mutable_protocolmessage();
  pm->set_type(proto::Message_ProtocolMessage_Type_GROUP_MEMBER_LABEL_CHANGE);
  pm->mutable_memberlabel()->set_label(memberLabel.substr(0, 30));
  pm->mutable_memberlabel()->set_labeltimestamp(utils::unixTimestampSeconds());
  MessageRelayOptions opts;
  opts.additionalNodes.push_back(node("meta", {{"tag_reason", "user_update"}, {"appdata", "member_tag"}}));
  return relayMessage(jid, msg, opts);
}

// ============================================================== sendMessage

WAMessage MessagesSendSocket::sendMessage(const std::string& jid, const utils::AnyMessageContent& content,
                                          const SendMessageOptions& options) {
  const auto me = user();
  if (!me) throw WaError("Not authenticated", 401);
  if (content.disappearingMessagesInChat && isJidGroup(jid)) {
    groupToggleEphemeral(jid, *content.disappearingMessagesInChat);
    WAMessage none;
    none.key.remoteJid = jid;
    return none;
  }
  utils::MessageGenerationOptions gen = static_cast<const utils::MessageGenerationOptions&>(options);  // the base part
  gen.userJid = me->id;
  gen.jid = jid;
  gen.tlsCaFile = config().tlsCaFile;
  if (gen.proxy.empty()) gen.proxy = config().fetchAgent;
  if (!gen.addressCache) gen.addressCache = config().addressCache;
  if (!gen.ipFamily) gen.ipFamily = config().ipFamily;
  if (gen.httpHeaders.empty()) gen.httpHeaders = config().options.headers;
  if (!gen.mediaCache) gen.mediaCache = config().mediaCache;
  if (!gen.videoThumbnailer) gen.videoThumbnailer = config().videoThumbnailer;
  if (!gen.upload)
    gen.upload = [this, &options](const Bytes& data, const utils::MediaType& type, const std::string& sha) {
      return waUploadToServer(data, type, sha, options.onUploadProgress);
    };
  if (gen.messageId.empty()) gen.messageId = utils::generateMessageIDV2(me->id);
  if (!gen.getUrlInfo && config().linkPreviews)
    gen.getUrlInfo = [this](const std::string& url) {
      utils::UrlInfoOptions o;
      o.thumbnailWidth = config().linkPreviewImageThumbnailWidth;
      o.tlsCaFile = config().tlsCaFile;
      o.proxy = config().fetchAgent;
      o.addressCache = config().addressCache;
      o.ipFamily = config().ipFamily;
      o.headers = config().options.headers;
      if (config().generateHighQualityLinkPreview)
        o.uploadImage = [this](const Bytes& data, const utils::MediaType& type, const std::string& sha) {
          return waUploadToServer(data, type, sha);
        };
      return utils::getUrlInfo(url, o);
    };
  if (!gen.getCallLink)
    gen.getCallLink = [this](const std::string& type, int64_t startTime) { return createCallLink(type, startTime); };
  WAMessage fullMsg = utils::generateWAMessage(jid, content, gen);

  MessageRelayOptions relay;
  relay.messageId = fullMsg.key.id;
  relay.useCachedGroupMetadata = options.useCachedGroupMetadata;
  relay.statusJidList = options.statusJidList;
  if (content.deleteKey) {
    // deleting someone else's message in a group = admin revoke
    relay.additionalAttributes["edit"] =
        isJidGroup(content.deleteKey->remoteJid) && !content.deleteKey->fromMe ? "8" : "7";
  } else if (content.edit) {
    relay.additionalAttributes["edit"] = "1";
  } else if (content.pin) {
    relay.additionalAttributes["edit"] = "2";
  } else if (content.poll) {
    relay.additionalNodes.push_back(node("meta", {{"polltype", "creation"}}));
  } else if (content.event) {
    relay.additionalNodes.push_back(node("meta", {{"event_type", "creation"}}));
  }
  relayMessage(jid, fullMsg.message(), relay);
  if (config().emitOwnEvents) post([this, fullMsg]() { upsertMessage(fullMsg, "append"); });
  return fullMsg;
}

// ============================================================== media

namespace {
std::string encodeURIComponent(const std::string& s) {
  static const char* hex = "0123456789ABCDEF";
  std::string out;
  for (unsigned char c : s) {
    if (std::isalnum(c) || std::strchr("-_.!~*'()", c)) out += static_cast<char>(c);
    else {
      out += '%';
      out += hex[c >> 4];
      out += hex[c & 15];
    }
  }
  return out;
}
}  // namespace

MessagesSendSocket::MediaConnInfo MessagesSendSocket::refreshMediaConn(bool forceGet) {
  std::lock_guard<std::mutex> lk(mediaMtx_);
  const auto now = std::chrono::steady_clock::now();
  if (mediaConn_ && !forceGet && now - mediaConn_->fetchDate <= std::chrono::seconds(mediaConn_->ttl))
    return *mediaConn_;
  const BinaryNode result = query(node("iq", {{"type", "set"}, {"xmlns", "w:m"}, {"to", kSWhatsAppNet}},
                                       std::vector<BinaryNode>{node("media_conn")}));
  const BinaryNode* mc = binary::getChild(result, "media_conn");
  if (!mc) throw WaError("media_conn missing in reply", 500);
  MediaConnInfo info;
  for (const BinaryNode* h : binary::getChildren(*mc, "host")) {
    MediaConnInfo::Host host;
    host.hostname = binary::attrOr(*h, "hostname");
    host.maxContentLengthBytes = parseUint(binary::attrOr(*h, "maxContentLengthBytes", "0")).value_or(0);
    info.hosts.push_back(host);
  }
  info.auth = binary::attrOr(*mc, "auth");
  info.ttl = parseInt(binary::attrOr(*mc, "ttl", "0")).value_or(info.ttl);
  info.fetchDate = now;
  if (!info.hosts.empty()) mediaHost_ = info.hosts.front().hostname;
  mediaConn_ = info;
  log::debug("fetched media conn");
  return info;
}

std::string MessagesSendSocket::mediaHost() {
  std::lock_guard<std::mutex> lk(mediaMtx_);
  return mediaHost_;
}

utils::MediaUploadResult MessagesSendSocket::waUploadToServer(const Bytes& data, const utils::MediaType& type,
                                                              const std::string& fileEncSha256B64,
                                                              const std::function<void(uint64_t, uint64_t)>& onSent) {
  MediaConnInfo uploadInfo = refreshMediaConn(false);
  std::vector<std::string> hosts = config().customUploadHosts;
  for (const auto& h : uploadInfo.hosts) hosts.push_back(h.hostname);
  const std::string token = utils::encodeBase64EncodedStringForUpload(fileEncSha256B64);
  utils::HttpOptions http = httpOptions();
  http.timeoutSecs = config().mediaUploadTimeoutMs ? std::max(1, config().mediaUploadTimeoutMs / 1000) : 60;
  http.headers["Content-Type"] = "application/octet-stream";
  http.headers["Origin"] = utils::kDefaultOrigin;
  http.onSent = onSent;
  const std::string body(data.begin(), data.end());

  for (const std::string& hostname : hosts) {
    log::debug("uploading to \"" + hostname + "\"");
    const std::string url = config().mediaUrlScheme + "://" + hostname + utils::mediaPath(type) + "/" + token +
                            "?auth=" + encodeURIComponent(uploadInfo.auth) + "&token=" + token;
    try {
      const utils::HttpResult r = utils::httpRequest("POST", url, body, http);
      std::optional<json::Doc> doc;
      try {
        doc.emplace(r.body);
      } catch (const std::exception&) {  // not JSON: handled as a failed upload below
      }
      auto field = [&](const char* k) {
        yyjson_val* v = doc ? json::get(doc->root(), k) : nullptr;
        if (yyjson_is_str(v)) return json::getString(v);
        if (yyjson_is_num(v)) return std::to_string(json::getInt(v));
        return std::string();
      };
      utils::MediaUploadResult res;
      res.mediaUrl = field("url");
      res.directPath = field("direct_path");
      if (!res.mediaUrl.empty() || !res.directPath.empty()) {
        res.metaHmac = field("meta_hmac");
        res.fbid = field("fbid");
        const std::string ts = field("ts");
        res.ts = parseInt(ts).value_or(0);
        return res;
      }
      uploadInfo = refreshMediaConn(true);
      throw WaError("upload failed, reason: HTTP " + std::to_string(r.status) + " " + r.body + r.error);
    } catch (const std::exception& e) {
      log::warn("Error in uploading to " + hostname + ": " + e.what());
    }
  }
  throw WaError("Media upload failed on all hosts", 500);
}

WAMessage MessagesSendSocket::updateMediaMessage(const WAMessage& message) {
  if (!message.hasMessage()) throw WaError("No message present", 400);
  const utils::MediaContent content = utils::assertMediaContent(message.message());
  const Bytes& mediaKey = content.downloadable.mediaKey;
  const auto me = user();
  if (!me) throw WaError("Not authenticated", 401);
  const BinaryNode request = utils::encryptMediaRetryRequest(message.key, mediaKey, me->id);
  const std::string id = message.key.id;
  const BinaryNode reply = waitForStanza(
      [id](const BinaryNode& n) {
        return n.tag == "notification" && binary::attrOr(n, "type") == "mediaretry" && binary::attrOr(n, "id") == id;
      },
      std::chrono::milliseconds(config().defaultQueryTimeoutMs), [&]() { sendNode(request); });

  const utils::MediaRetryUpdate update = utils::decodeMediaRetryNode(reply);
  if (update.error) throw WaError(*update.error, update.errorCode ? update.errorCode : 500);
  proto::MediaRetryNotification media;
  try {
    media = utils::decryptMediaRetryData(*update.ciphertext, *update.iv, mediaKey, id);
  } catch (const std::exception& e) {
    // Seen for media from before a chat's move to LID addressing: the phone
    // answers under a key other than this message's (WhiskeySockets/Baileys#2714).
    throw WaError(std::string("media re-upload reply could not be decrypted with the message's media key: ") + e.what(),
                  412);
  }
  if (media.result() != proto::MediaRetryNotification_ResultType_SUCCESS) {
    const int status = utils::getStatusCodeForMediaRetry(media.result());
    throw WaError(
        "Media re-upload failed by device (" + proto::MediaRetryNotification_ResultType_Name(media.result()) + ")",
        status ? status : 404);
  }

  WAMessage updated = message;
  proto::Message* inner = updated.mutableMessage();
  // the media field inside (possibly wrapped) content
  for (int depth = 0; depth < 5; depth++) {
    const proto::Message* n = utils::normalizeMessageContent(inner);
    if (n == inner) break;
    inner = const_cast<proto::Message*>(n);
  }
  const google::protobuf::FieldDescriptor* f = inner->GetDescriptor()->FindFieldByName(content.contentType);
  if (f && f->cpp_type() == google::protobuf::FieldDescriptor::CPPTYPE_MESSAGE) {
    google::protobuf::Message* m = inner->GetReflection()->MutableMessage(inner, f);
    auto set = [&](const char* name, const std::string& v) {
      if (const auto* fd = m->GetDescriptor()->FindFieldByName(name)) m->GetReflection()->SetString(m, fd, v);
    };
    set("directPath", media.directpath());
    set("url", utils::getUrlFromDirectPath(media.directpath(), mediaHost(), config().mediaUrlScheme));
  }
  log::debug("media update successful for " + id);
  WAMessageUpdate u;
  u.key = message.key;
  *u.update.mutable_message() = updated.message();
  ev.emit(MessagesUpdate{{u}});
  return updated;
}

void MessagesSendSocket::downloadMediaMessage(const WAMessage& message, const utils::MediaDecryptor::Sink& sink,
                                              utils::MediaDownloadOptions opts) {
  if (!message.hasMessage()) throw WaError("No message present", 400);
  if (opts.tlsCaFile.empty()) opts.tlsCaFile = config().tlsCaFile;
  if (opts.proxy.empty()) opts.proxy = config().fetchAgent;
  if (!opts.addressCache) opts.addressCache = config().addressCache;
  if (!opts.ipFamily) opts.ipFamily = config().ipFamily;
  for (const auto& [k, v] : config().options.headers) opts.headers.emplace(k, v);
  opts.scheme = config().mediaUrlScheme;
  const utils::MediaContent media = utils::assertMediaContent(message.message());
  try {
    utils::downloadContentFromMessage(media.downloadable, media.mediaType, sink, opts);
  } catch (const WaError& e) {
    // 404/410, or the 403 an expired link gets (e.data: the link requested)
    if (!utils::mediaReuploadRequired(e.statusCode, e.data, utils::unixTimestampSeconds())) throw;
    log::info("media gone from the CDN (HTTP " + std::to_string(e.statusCode) + "), requesting a re-upload of " +
              message.key.id);
    const WAMessage updated = updateMediaMessage(message);
    const utils::MediaContent fresh = utils::assertMediaContent(updated.message());
    utils::downloadContentFromMessage(fresh.downloadable, fresh.mediaType, sink, opts);
  }
}

Bytes MessagesSendSocket::downloadMediaMessage(const WAMessage& message, utils::MediaDownloadOptions opts) {
  Bytes out;
  downloadMediaMessage(message, [&](const uint8_t* d, size_t n) { out.insert(out.end(), d, d + n); }, std::move(opts));
  return out;
}

}  // namespace wa::socket
