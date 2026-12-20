#include "socket/chats.h"

#include <algorithm>

#include "binary/jid.h"
#include "binary/node_utils.h"
#include "common.h"
#include "logger.h"
#include "utils/generics.h"
#include "utils/history.h"
#include "utils/image.h"
#include "utils/media.h"
#include "utils/proto_json.h"
#include "utils/tc_token.h"

namespace wa::socket {

using namespace std::chrono_literals;
using binary::BinaryNode;
using binary::kSWhatsAppNet;
using binary::node;
using namespace binary;  // jid helpers
using HType = proto::HistorySync_HistorySyncType;

namespace {
constexpr auto kHistorySyncPausedTimeout = std::chrono::milliseconds(120'000);
constexpr auto kAwaitingInitialSyncTimeout = std::chrono::milliseconds(20'000);

bool isProcessableHistoryType(int t) {  // PROCESSABLE_HISTORY_TYPES
  switch (t) {
    case HType::HistorySync_HistorySyncType_INITIAL_BOOTSTRAP:
    case HType::HistorySync_HistorySyncType_PUSH_NAME:
    case HType::HistorySync_HistorySyncType_RECENT:
    case HType::HistorySync_HistorySyncType_FULL:
    case HType::HistorySync_HistorySyncType_ON_DEMAND:
    case HType::HistorySync_HistorySyncType_NON_BLOCKING_DATA:
    case HType::HistorySync_HistorySyncType_INITIAL_STATUS_V3: return true;
    default: return false;
  }
}

std::string contentText(const BinaryNode& n) {
  if (auto* b = std::get_if<Bytes>(&n.content)) return std::string(b->begin(), b->end());
  if (auto* s = std::get_if<std::string>(&n.content)) return *s;
  return "";
}
}  // namespace

// ============================================================== lifecycle

ChatsSocket::ChatsSocket(auth::Config cfg, auth::AuthState& auth)
    : WASocket(std::move(cfg), auth),
      placeholderResendCache_(config().placeholderResendCache
                                  ? config().placeholderResendCache
                                  : utils::makeMemoryCacheStore<std::optional<WAMessage>>(utils::kMsgRetryTtl)) {
  lastAppStateKeyId_ = creds().myAppStateKeyId;
  onNode("CB:presence", [this](const BinaryNode& n) { handlePresenceUpdate(n); });
  onNode("CB:chatstate", [this](const BinaryNode& n) { handlePresenceUpdate(n); });
  onNode("CB:ib,,dirty", [this](const BinaryNode& n) { handleDirty(n); });

  ev.on<ConnectionUpdate>([this](const ConnectionUpdate& u) { onConnectionUpdate(u); });

  // an app-state key arrived: re-sync the collections that were waiting for it
  ev.on<CredsUpdate>([this](const CredsUpdate& u) {
    const std::optional<std::string> keyId = u.creds.myAppStateKeyId;
    std::vector<utils::WAPatchName> collections;
    {
      std::lock_guard<std::mutex> lk(privacyMtx_);
      if (keyId == lastAppStateKeyId_ || !keyId) return;
      lastAppStateKeyId_ = keyId;
      if (blockedCollections_.empty()) return;
      if (syncState_ == SyncState::Syncing) {  // the full sync covers them
        blockedCollections_.clear();
        return;
      }
      collections.assign(blockedCollections_.begin(), blockedCollections_.end());
      blockedCollections_.clear();
    }
    log::info("app state sync key arrived, re-syncing blocked collections");
    post([this, collections]() {
      try {
        resyncAppState(collections, false);
      } catch (const std::exception& e) {
        log::error(std::string("blocked collections resync: ") + e.what());
      }
    });
  });

  ev.on<LidMappingUpdate>([this](const LidMappingUpdate& u) {
    try {
      signalRepository().lidMapping().storeLIDPNMappings({{u.pn, u.lid}});
    } catch (const std::exception& e) {
      log::warn(std::string("Failed to store LID-PN mapping: ") + e.what());
    }
  });
}

ChatsSocket::~ChatsSocket() { shutdown(); }

ChatsSocket::SyncState ChatsSocket::syncState() const {
  std::lock_guard<std::mutex> lk(privacyMtx_);
  return syncState_;
}

void ChatsSocket::onConnectionUpdate(const ConnectionUpdate& u) {
  if (u.connection == "close") {
    std::lock_guard<std::mutex> lk(privacyMtx_);
    blockedCollections_.clear();
    if (historyPausedTimer_) cancelScheduled(*historyPausedTimer_);
    if (awaitingSyncTimer_) cancelScheduled(*awaitingSyncTimer_);
    historyPausedTimer_.reset();
    awaitingSyncTimer_.reset();
    syncState_ = SyncState::Connecting;
    privacySettings_.reset();
  }
  if (u.connection == "open") {
    // after the other "open" listeners, like Baileys' un-awaited promises
    post([this]() {
      if (config().fireInitQueries) executeInitQueries();
      try {
        sendPresenceUpdate(config().markOnlineOnConnect ? "available" : "unavailable");
      } catch (const std::exception& e) {
        log::warn(std::string("presence update requests: ") + e.what());
      }
    });
  }
  if (!u.receivedPendingNotifications.value_or(false)) return;

  std::lock_guard<std::mutex> lk(privacyMtx_);
  if (syncState_ != SyncState::Connecting) return;
  initialBootstrapComplete_ = recentSyncComplete_ = false;
  if (historyPausedTimer_) cancelScheduled(*historyPausedTimer_);
  historyPausedTimer_.reset();
  syncState_ = SyncState::AwaitingInitialSync;
  log::info("Connection is now AwaitingInitialSync, buffering events");
  ev.buffer();

  proto::Message_HistorySyncNotification recent;
  recent.set_synctype(proto::Message_HistorySyncType_RECENT);
  if (!shouldSyncHistory(recent)) {
    log::info("History sync is disabled by config, not waiting for notification. Transitioning to Online.");
    syncState_ = SyncState::Online;
    post([this]() { ev.flush(); });  // setTimeout(() => ev.flush(), 0)
    return;
  }
  if (creds().accountSyncCounter > 0) {
    log::info("Reconnection with existing sync data, skipping history sync wait. Transitioning to Online.");
    syncState_ = SyncState::Online;
    post([this]() { ev.flush(); });
    return;
  }
  log::info("First connection, awaiting history sync notification with a 20s timeout.");
  if (awaitingSyncTimer_) cancelScheduled(*awaitingSyncTimer_);
  awaitingSyncTimer_ = schedule(kAwaitingInitialSyncTimeout, [this]() {
    {
      std::lock_guard<std::mutex> lk2(privacyMtx_);
      awaitingSyncTimer_.reset();
      if (syncState_ != SyncState::AwaitingInitialSync) return;
      syncState_ = SyncState::Online;
    }
    log::warn("Timeout in AwaitingInitialSync, forcing state to Online and flushing buffer");
    ev.flush();
    // later history still goes through processMessage; skip the wait next time
    updateCreds([](auth::AuthCreds& c) { c.accountSyncCounter++; });
  });
}

void ChatsSocket::executeInitQueries() {
  // chats.ts: Promise.all([fetchProps(), fetchBlocklist(), fetchPrivacySettings()]). The three
  // go out together - one round trip, not three - and each reply is taken on its own: a failure
  // is logged and the others still apply.
  auto send = [this](const char* what, const std::function<BinaryNode()>& iq) -> std::optional<PendingQuery> {
    try {
      return sendQuery(iq());
    } catch (const std::exception& e) {
      log::warn(std::string("init queries (") + what + "): " + e.what());
      return std::nullopt;
    }
  };
  auto take = [this](const char* what, std::optional<PendingQuery>& q,
                     const std::function<void(const BinaryNode&)>& apply) {
    if (!q) return;
    try {
      apply(awaitQuery(*q));
    } catch (const std::exception& e) {
      log::warn(std::string("init queries (") + what + "): " + e.what());
    }
  };
  std::optional<PendingQuery> props = send("props", [this] { return propsIq(); });
  std::optional<PendingQuery> blocklist = send("blocklist", [] { return blocklistIq(); });
  std::optional<PendingQuery> privacy =  // fetchPrivacySettings(): only when not known yet
      cachedPrivacySettings() ? std::optional<PendingQuery>() : send("privacy", [] { return privacyIq(); });
  take("props", props, [this](const BinaryNode& r) { applyProps(r); });
  take("blocklist", blocklist, [](const BinaryNode& r) { (void)blocklistFrom(r); });
  take("privacy", privacy, [this](const BinaryNode& r) { applyPrivacySettings(r); });
}

// ============================================================== messages + history

bool ChatsSocket::shouldSyncHistory(const proto::Message_HistorySyncNotification& hist) const {
  if (config().shouldSyncHistoryMessage) return config().shouldSyncHistoryMessage(hist);
  return hist.synctype() != proto::Message_HistorySyncType_FULL;
}

void ChatsSocket::upsertMessage(const WAMessage& msg, const MessageUpsertType& type) {
  EventBuffer::Scope buffered(&eventBuffer());  // ev.createBufferedFunction
  ev.emit(MessagesUpsert{{msg}, type, std::nullopt});

  const auto c = credsView();
  const std::string meId = c->me ? c->me->id : "";
  if (msg.info.has_pushname() && !msg.info.pushname().empty()) {
    std::string jid = msg.key.fromMe ? meId : (!msg.key.participant.empty() ? msg.key.participant : msg.key.remoteJid);
    jid = jidNormalizedUser(jid);
    if (!msg.key.fromMe) {
      Contact contact;
      contact.id = jid;
      contact.notify = msg.info.pushname();
      if (msg.info.has_verifiedbizname()) contact.verifiedName = msg.info.verifiedbizname();
      ev.emit(ContactsUpdate{{contact}});
    }
    if (msg.key.fromMe && c->me && c->me->name != msg.info.pushname()) {
      const std::string name = msg.info.pushname();
      updateCreds([&](auth::AuthCreds& cr) {
        if (cr.me) cr.me->name = name;
      });
    }
  }

  const proto::Message_HistorySyncNotification* historyMsg =
      utils::getHistoryMsg(msg.hasMessage() ? &msg.message() : nullptr);
  const bool shouldProcessHistoryMsg =
      historyMsg && shouldSyncHistory(*historyMsg) && isProcessableHistoryType(historyMsg->synctype());

  bool runAppStateSync = false;
  if (historyMsg && shouldProcessHistoryMsg) {
    const int syncType = historyMsg->synctype();
    std::vector<MessagingHistoryStatus> statuses;
    {
      std::lock_guard<std::mutex> lk(privacyMtx_);
      if (syncType == proto::Message_HistorySyncType_INITIAL_BOOTSTRAP && !initialBootstrapComplete_) {
        initialBootstrapComplete_ = true;
        statuses.push_back({syncType, "complete", true});
      }
      if (syncType == proto::Message_HistorySyncType_RECENT && historyMsg->progress() == 100 && !recentSyncComplete_) {
        recentSyncComplete_ = true;
        if (historyPausedTimer_) cancelScheduled(*historyPausedTimer_);
        historyPausedTimer_.reset();
        statuses.push_back({syncType, "complete", true});
      }
      // every RECENT chunk re-arms the 120s "paused" timer (WA Web handleChunkProgress)
      if (syncType == proto::Message_HistorySyncType_RECENT && !recentSyncComplete_) {
        if (historyPausedTimer_) cancelScheduled(*historyPausedTimer_);
        historyPausedTimer_ = schedule(kHistorySyncPausedTimeout, [this]() {
          {
            std::lock_guard<std::mutex> lk2(privacyMtx_);
            historyPausedTimer_.reset();
            if (recentSyncComplete_) return;
            recentSyncComplete_ = true;
          }
          ev.emit(MessagingHistoryStatus{proto::Message_HistorySyncType_RECENT, "paused", false});
        });
      }
    }
    for (const auto& s : statuses) ev.emit(s);
  }

  if (historyMsg) {
    bool flushNow = false;
    {
      std::lock_guard<std::mutex> lk(privacyMtx_);
      if (syncState_ == SyncState::AwaitingInitialSync) {
        if (awaitingSyncTimer_) cancelScheduled(*awaitingSyncTimer_);
        awaitingSyncTimer_.reset();
        if (shouldProcessHistoryMsg) {
          syncState_ = SyncState::Syncing;
          log::info("Transitioned to Syncing state");  // doAppStateSync flushes when done
        } else {
          syncState_ = SyncState::Online;
          log::info("History sync skipped, transitioning to Online state and flushing buffer");
          flushNow = true;
        }
      }
      runAppStateSync = shouldProcessHistoryMsg && syncState_ == SyncState::Syncing;
    }
    if (flushNow) ev.flush();
  }

  utils::ProcessMessageContext ctx;
  ctx.shouldProcessHistoryMsg = shouldProcessHistoryMsg;
  ctx.creds = c;
  ctx.keyStore = &keys();
  ctx.signalRepository = &signalRepository();
  ctx.ev = &ev;
  ctx.placeholderResendCache = placeholderResendCache_.get();
  ctx.updateCreds = [this](const std::function<void(auth::AuthCreds&)>& m) { updateCreds(m); };
  ctx.getMessage = config().getMessage;
  ctx.processHistorySync = [this](const proto::Message_HistorySyncNotification& h, const WAMessage& m, bool latest) {
    processHistorySync(h, m, latest);
  };
  // Baileys runs the app-state sync and processMessage concurrently
  if (runAppStateSync) doAppStateSync();
  utils::processMessage(msg, ctx);

  // the app state key arrived while waiting to sync: sync now
  if (msg.hasMessage() && msg.message().has_protocolmessage() &&
      msg.message().protocolmessage().has_appstatesynckeyshare() && syncState() == SyncState::Syncing)
    doAppStateSync();
}

void ChatsSocket::doAppStateSync() {
  {
    std::lock_guard<std::mutex> lk(privacyMtx_);
    if (syncState_ != SyncState::Syncing) return;
    blockedCollections_.clear();  // every collection is synced now
  }
  log::info("Doing app state sync");
  try {
    resyncAppState(utils::allPatchNames(), true);
  } catch (const std::exception& e) {
    log::warn(std::string("app state sync failed: ") + e.what());
  }
  {
    std::lock_guard<std::mutex> lk(privacyMtx_);
    syncState_ = SyncState::Online;
  }
  log::info("App state sync complete, transitioning to Online state and flushing buffer");
  ev.flush();
  updateCreds([](auth::AuthCreds& c) { c.accountSyncCounter++; });
}

void ChatsSocket::processHistorySync(const proto::Message_HistorySyncNotification& hist, const WAMessage& msg,
                                     bool isLatest) {
  (void)msg;
  utils::HistoryData data;
  try {
    data = utils::downloadAndProcessHistorySyncNotification(hist, mediaDownloadOptions());
  } catch (const std::exception& e) {
    log::error(std::string("failed to download history sync: ") + e.what());
    return;
  }
  if (!data.lidPnMappings.empty()) {
    std::vector<signal::LIDMapping> pairs;
    for (const auto& [lid, pn] : data.lidPnMappings) pairs.push_back({pn, lid});
    try {
      signalRepository().lidMapping().storeLIDPNMappings(pairs);
    } catch (const std::exception& e) {
      log::warn(std::string("failed to store LID-PN mappings from history sync: ") + e.what());
    }
  }
  // process-message.ts storeTcTokensFromHistorySync
  try {
    std::vector<std::string> stored;
    for (const Chat& chat : data.chats) {
      if (chat.tctoken().empty() || !chat.tctokentimestamp()) continue;
      const std::string storageJid =
          utils::resolveTcTokenJid(jidNormalizedUser(chat.id()), signalRepository().lidMapping());
      std::optional<utils::TcTokenEntry> existing;
      if (auto raw = keys().getOne(auth::KeyType::TcToken, storageJid)) existing = utils::decodeTcToken(*raw);
      const int64_t existingTs = existing && existing->timestamp ? parseInt(*existing->timestamp).value_or(0) : 0;
      const int64_t ts = static_cast<int64_t>(chat.tctokentimestamp());
      if (existingTs > 0 && existingTs >= ts) continue;
      utils::TcTokenEntry e = existing.value_or(utils::TcTokenEntry{});
      e.token = Bytes(chat.tctoken().begin(), chat.tctoken().end());
      e.timestamp = std::to_string(ts);
      if (chat.tctokensendertimestamp()) e.senderTimestamp = static_cast<int64_t>(chat.tctokensendertimestamp());
      keys().setOne(auth::KeyType::TcToken, storageJid, utils::encodeTcToken(e));
      stored.push_back(storageJid);
    }
    if (!stored.empty())
      keys().setOne(auth::KeyType::TcToken, utils::kTcTokenIndexKey,
                    utils::buildMergedTcTokenIndexWrite(keys(), stored));
  } catch (const std::exception& e) {
    log::warn(std::string("failed to store tctokens from history sync: ") + e.what());
  }

  MessagingHistorySet set;
  set.chats = std::move(data.chats);
  set.contacts = std::move(data.contacts);
  set.messages = std::move(data.messages);
  set.lidPnMappings = std::move(data.lidPnMappings);
  set.pastParticipants = std::move(data.pastParticipants);
  set.lastMessageRecvTimestamps = std::move(data.lastMessageRecvTimestamps);
  set.progress = data.progress;
  set.syncType = data.syncType;
  if (hist.synctype() != proto::Message_HistorySyncType_ON_DEMAND) set.isLatest = isLatest;
  if (hist.has_chunkorder()) set.chunkOrder = hist.chunkorder();
  if (hist.has_peerdatarequestsessionid()) set.peerDataRequestSessionId = hist.peerdatarequestsessionid();
  ev.emit(std::move(set));
}

utils::MediaDownloadOptions ChatsSocket::mediaDownloadOptions() const {
  utils::MediaDownloadOptions opts;
  opts.tlsCaFile = config().tlsCaFile;
  opts.proxy = config().fetchAgent;
  opts.addressCache = config().addressCache;
  opts.ipFamily = config().ipFamily;
  opts.headers = config().options.headers;
  opts.scheme = config().mediaUrlScheme;
  return opts;
}

// ============================================================== app state

std::optional<proto::Message_AppStateSyncKeyData> ChatsSocket::getAppStateSyncKey(const std::string& keyId) {
  auto raw = keys().getOne(auth::KeyType::AppStateSyncKey, keyId);
  if (!raw) return std::nullopt;
  proto::Message_AppStateSyncKeyData data;
  if (!utils::protoFromJson(*raw, &data)) return std::nullopt;
  return data;
}

void ChatsSocket::processMutations(const utils::ChatMutationMap& mutations, bool isInitialSync) {
  const auto c = creds();
  utils::SyncActionContext ctx;
  ctx.ev = &ev;
  if (c.me) ctx.meName = c.me->name;
  ctx.isInitialSync = isInitialSync;
  ctx.unarchiveChats = c.accountSettings.unarchiveChats;
  ctx.updateCreds = [this](const std::function<void(auth::AuthCreds&)>& m) { updateCreds(m); };
  mutations.forEach([&](const utils::ChatMutation& m) {
    try {
      utils::processSyncAction(m, ctx);
    } catch (const std::exception& e) {
      log::warn(std::string("failed to process sync action: ") + e.what());
    }
  });
}

void ChatsSocket::resyncAppState(const std::vector<utils::WAPatchName>& collections, bool isInitialSync) {
  EventBuffer::Scope buffered(&eventBuffer());  // ev.createBufferedFunction
  std::map<std::string, std::optional<proto::Message_AppStateSyncKeyData>> keyCache;
  const utils::AppStateKeyFetcher getKey = [&](const std::string& id) {
    auto it = keyCache.find(id);
    if (it == keyCache.end()) it = keyCache.emplace(id, getAppStateSyncKey(id)).first;
    return it->second;
  };
  const utils::BlobDownloader download = [this](const proto::ExternalBlobReference& ref) {
    utils::DownloadableMessage d;
    d.mediaKey = Bytes(ref.mediakey().begin(), ref.mediakey().end());
    d.directPath = ref.directpath();
    return utils::downloadContentFromMessage(d, "md-app-state", mediaDownloadOptions());
  };
  const auto macs = config().appStateMacVerification;

  std::map<utils::WAPatchName, int64_t> initialVersionMap;
  utils::ChatMutationMap globalMutationMap;
  const auto me = user();

  keys().transaction(
      [&]() {
        std::vector<utils::WAPatchName> toHandle = collections;
        std::map<utils::WAPatchName, int> attempts;
        std::set<utils::WAPatchName> forceSnapshot;
        while (!toHandle.empty()) {
          std::map<utils::WAPatchName, utils::LTHashState> states;
          std::vector<BinaryNode> nodes;
          for (const auto& name : toHandle) {
            utils::LTHashState state;
            if (auto raw = keys().getOne(auth::KeyType::AppStateSyncVersion, name)) {
              state = utils::LTHashState::fromJson(*raw);
              initialVersionMap.emplace(name, state.version);
            }
            states[name] = state;
            const bool force = forceSnapshot.erase(name) > 0;
            log::info("resyncing " + name + " from v" + std::to_string(state.version) +
                      (force ? " (forcing snapshot)" : ""));
            nodes.push_back(node("collection", {{"name", name},
                                                {"version", std::to_string(state.version)},
                                                {"return_snapshot", (force || !state.version) ? "true" : "false"}}));
          }
          const BinaryNode result =
              query(node("iq", {{"to", kSWhatsAppNet}, {"xmlns", "w:sync:app:state"}, {"type", "set"}},
                         std::vector<BinaryNode>{node("sync", {}, std::move(nodes))}));
          const auto decoded = utils::extractSyncdPatches(result, download);
          std::vector<utils::WAPatchName> done;
          for (const auto& coll : decoded) {
            const utils::WAPatchName& name = coll.name;
            auto initialVersion = [&]() -> std::optional<int64_t> {
              auto it = initialVersionMap.find(name);
              if (it == initialVersionMap.end()) return std::nullopt;
              return it->second;
            };
            try {
              if (coll.snapshot) {
                auto r = utils::decodeSyncdSnapshot(name, *coll.snapshot, getKey, initialVersion(), macs.snapshot);
                states[name] = r.state;
                globalMutationMap.merge(r.mutationMap);
                log::info("restored state of " + name + " from snapshot to v" + std::to_string(r.state.version));
                keys().setOne(auth::KeyType::AppStateSyncVersion, name, r.state.toJson());
              }
              if (!coll.patches.empty()) {
                auto r = utils::decodePatches(name, coll.patches, states[name], getKey, download, initialVersion(),
                                              macs.patch);
                keys().setOne(auth::KeyType::AppStateSyncVersion, name, r.state.toJson());
                log::info("synced " + name + " to v" + std::to_string(r.state.version));
                initialVersionMap[name] = r.state.version;
                globalMutationMap.merge(r.mutationMap);
              }
              if (coll.hasMorePatches) log::info(name + " has more patches...");
              else done.push_back(name);
            } catch (const utils::MissingAppStateKeyError& e) {
              const int n = ++attempts[name];
              if (n >= utils::kMaxSyncAttempts) {
                log::warn(name + " blocked on missing key, parking until the key arrives: " + e.what());
                std::lock_guard<std::mutex> lk(privacyMtx_);
                blockedCollections_.insert(name);
                done.push_back(name);
              } else {
                log::info(name + " blocked on missing key, retrying with snapshot");
                forceSnapshot.insert(name);
              }
            } catch (const std::exception& e) {
              const int n = ++attempts[name];
              if (n >= utils::kMaxSyncAttempts) {
                log::warn("failed to sync " + name + ", giving up: " + e.what());
                done.push_back(name);
              } else {
                log::info("failed to sync " + name + ", forcing snapshot retry: " + e.what());
                forceSnapshot.insert(name);
              }
            }
          }
          // collections the server did not mention count as done (no loop forever)
          std::vector<utils::WAPatchName> next;
          for (const auto& name : toHandle) {
            const bool finished = std::find(done.begin(), done.end(), name) != done.end();
            const bool mentioned =
                std::any_of(decoded.begin(), decoded.end(), [&](const auto& c) { return c.name == name; });
            if (!finished && mentioned) next.push_back(name);
          }
          toHandle = std::move(next);
        }
      },
      me ? me->id : "resync-app-state");

  processMutations(globalMutationMap, isInitialSync);
}

void ChatsSocket::appPatch(const utils::WAPatchCreate& patchCreate) {
  const std::string name = patchCreate.type;
  const auto c = creds();
  if (!c.myAppStateKeyId || c.myAppStateKeyId->empty()) throw WaError("App state key not present!", 400);
  const std::string keyId = *c.myAppStateKeyId;
  const auto getKey = [this](const std::string& id) { return getAppStateSyncKey(id); };
  utils::LTHashState initial;
  utils::EncodedPatch encoded;
  {
    std::lock_guard<std::mutex> lk(appStatePatchMtx_);
    keys().transaction(
        [&]() {
          resyncAppState({name}, false);
          if (auto raw = keys().getOne(auth::KeyType::AppStateSyncVersion, name))
            initial = utils::LTHashState::fromJson(*raw);
          encoded = utils::encodeSyncdPatch(patchCreate, keyId, initial, getKey);
          const std::string patch = encoded.patch.SerializeAsString();
          query(node("iq", {{"to", kSWhatsAppNet}, {"type", "set"}, {"xmlns", "w:sync:app:state"}},
                     std::vector<BinaryNode>{
                         node("sync", {},
                              std::vector<BinaryNode>{node(
                                  "collection",
                                  {{"name", name},
                                   {"version", std::to_string(encoded.state.version - 1)},
                                   {"return_snapshot", "false"}},
                                  std::vector<BinaryNode>{node("patch", {}, Bytes(patch.begin(), patch.end()))})})}));
          keys().setOne(auth::KeyType::AppStateSyncVersion, name, encoded.state.toJson());
        },
        c.me ? c.me->id : "app-patch");
  }
  if (config().emitOwnEvents) {
    proto::SyncdPatch patch = encoded.patch;
    patch.mutable_version()->set_version(static_cast<uint64_t>(encoded.state.version));
    const auto decoded = utils::decodePatches(name, {patch}, initial, getKey, {}, std::nullopt, true);
    processMutations(decoded.mutationMap, false);
  }
}

void ChatsSocket::chatModify(const utils::ChatModification& mod, const std::string& jid) {
  appPatch(utils::chatModificationToAppPatch(mod, jid));
}

void ChatsSocket::star(const std::string& jid, const std::vector<std::pair<std::string, bool>>& messages,
                       bool starred) {
  utils::ChatModification m;
  m.star = utils::ChatModification::Star{messages, starred};
  chatModify(m, jid);
}

void ChatsSocket::addOrEditContact(const std::string& jid, const proto::SyncActionValue_ContactAction& contact) {
  utils::ChatModification m;
  m.contact = contact;
  chatModify(m, jid);
}

void ChatsSocket::removeContact(const std::string& jid) {
  utils::ChatModification m;
  m.contact = std::optional<proto::SyncActionValue_ContactAction>{};
  chatModify(m, jid);
}

void ChatsSocket::addLabel(const std::string& jid, const utils::ChatModification::Label& label) {
  utils::ChatModification m;
  m.addLabel = label;
  chatModify(m, jid);
}

void ChatsSocket::addChatLabel(const std::string& jid, const std::string& labelId) {
  utils::ChatModification m;
  m.addChatLabel = labelId;
  chatModify(m, jid);
}

void ChatsSocket::removeChatLabel(const std::string& jid, const std::string& labelId) {
  utils::ChatModification m;
  m.removeChatLabel = labelId;
  chatModify(m, jid);
}

void ChatsSocket::addMessageLabel(const std::string& jid, const std::string& messageId, const std::string& labelId) {
  utils::ChatModification m;
  m.addMessageLabel = std::make_pair(messageId, labelId);
  chatModify(m, jid);
}

void ChatsSocket::removeMessageLabel(const std::string& jid, const std::string& messageId, const std::string& labelId) {
  utils::ChatModification m;
  m.removeMessageLabel = std::make_pair(messageId, labelId);
  chatModify(m, jid);
}

void ChatsSocket::addOrEditQuickReply(const utils::ChatModification::QuickReply& quickReply) {
  utils::ChatModification m;
  m.quickReply = quickReply;
  chatModify(m, "");
}

void ChatsSocket::removeQuickReply(const std::string& timestamp) {
  utils::ChatModification m;
  m.quickReply = utils::ChatModification::QuickReply{timestamp, "", "", true};
  chatModify(m, "");
}

void ChatsSocket::updateDisableLinkPreviewsPrivacy(bool disabled) {
  utils::ChatModification m;
  proto::SyncActionValue_PrivacySettingDisableLinkPreviewsAction a;
  a.set_ispreviewsdisabled(disabled);
  m.disableLinkPreviews = a;
  chatModify(m, "");
}

void ChatsSocket::updateProfileName(const std::string& name) {
  utils::ChatModification m;
  m.pushNameSetting = name;
  chatModify(m, "");
}

// ============================================================== presence

void ChatsSocket::sendPresenceUpdate(const std::string& type, const std::string& toJid) {
  const std::optional<auth::Me> me = user();
  if (!me) return;
  if (type == "available" || type == "unavailable") {
    if (!me->name || me->name->empty()) {
      log::warn("no name present, ignoring presence update request...");
      return;
    }
    ev.emit(ConnectionUpdate{.isOnline = type == "available"});
    if (type == "available") sendUnifiedSession();
    std::string name = *me->name;
    std::erase(name, '@');
    sendNode(node("presence", {{"name", name}, {"type", type}}));
  } else {
    const bool isLid = jidDecode(toJid).server == "lid";
    BinaryNode state = type == "recording" ? node("composing", {{"media", "audio"}}) : node(type);
    sendNode(node("chatstate", {{"from", isLid ? me->lid.value_or("") : me->id}, {"to", toJid}},
                  std::vector<BinaryNode>{state}));
  }
}

void ChatsSocket::presenceSubscribe(const std::string& toJid) {
  const std::string normalized = jidNormalizedUser(toJid);
  BinaryNode n = node("presence", {{"to", toJid}, {"id", generateMessageTag()}, {"type", "subscribe"}});
  if (isPnUser(normalized) || isLidUser(normalized)) {
    if (auto tc = utils::buildTcTokenFromJid(normalized, keys(), signalRepository().lidMapping()))
      n.content = std::move(*tc);
  }
  sendNode(n);
}

void ChatsSocket::handlePresenceUpdate(const BinaryNode& n) {
  const std::string jid = binary::attrOr(n, "from");
  const std::string participant = binary::attrOr(n, "participant").empty() ? jid : binary::attrOr(n, "participant");
  if (jid != kSWhatsAppNet && config().shouldIgnoreJid && config().shouldIgnoreJid(jid)) return;
  PresenceData presence;
  if (n.tag == "presence") {
    presence.lastKnownPresence = binary::attrOr(n, "type") == "unavailable" ? "unavailable" : "available";
    const std::string last = binary::attrOr(n, "last");
    if (last != "deny") presence.lastSeen = parseInt(last);
    if (auto count = binary::attr(n, "count"))
      if (const auto online = parseInt(*count)) presence.groupOnlineCount = static_cast<int>(*online);
  } else {
    const auto& kids = binary::getAllChildren(n);
    if (kids.empty()) {
      log::error("recv invalid presence node");
      return;
    }
    std::string type = kids[0].tag;
    if (type == "paused") type = "available";
    if (binary::attrOr(kids[0], "media") == "audio") type = "recording";
    presence.lastKnownPresence = type;
  }
  ev.emit(PresenceUpdate{jid, {{participant, presence}}});
}

// ============================================================== privacy

std::optional<std::map<std::string, std::string>> ChatsSocket::cachedPrivacySettings() const {
  std::lock_guard<std::mutex> lk(privacyMtx_);
  return privacySettings_;
}

BinaryNode ChatsSocket::privacyIq() {
  return node("iq", {{"xmlns", "privacy"}, {"to", kSWhatsAppNet}, {"type", "get"}},
              std::vector<BinaryNode>{node("privacy")});
}

std::map<std::string, std::string> ChatsSocket::fetchPrivacySettings(bool force) {
  if (!force)
    if (auto cached = cachedPrivacySettings()) return *cached;
  return applyPrivacySettings(query(privacyIq()));
}

std::map<std::string, std::string> ChatsSocket::applyPrivacySettings(const BinaryNode& r) {
  const auto& kids = binary::getAllChildren(r);
  std::map<std::string, std::string> settings =
      kids.empty() ? std::map<std::string, std::string>{} : binary::reduceToDictionary(kids[0], "category");
  std::lock_guard<std::mutex> lk(privacyMtx_);
  privacySettings_ = settings;
  return settings;
}

void ChatsSocket::privacyQuery(const std::string& name, const std::string& value) {
  query(node("iq", {{"xmlns", "privacy"}, {"to", kSWhatsAppNet}, {"type", "set"}},
             std::vector<BinaryNode>{
                 node("privacy", {}, std::vector<BinaryNode>{node("category", {{"name", name}, {"value", value}})})}));
}

void ChatsSocket::updateMessagesPrivacy(const std::string& v) { privacyQuery("messages", v); }
void ChatsSocket::updateCallPrivacy(const std::string& v) { privacyQuery("calladd", v); }
void ChatsSocket::updateLastSeenPrivacy(const std::string& v) { privacyQuery("last", v); }
void ChatsSocket::updateOnlinePrivacy(const std::string& v) { privacyQuery("online", v); }
void ChatsSocket::updateProfilePicturePrivacy(const std::string& v) { privacyQuery("profile", v); }
void ChatsSocket::updateStatusPrivacy(const std::string& v) { privacyQuery("status", v); }
void ChatsSocket::updateReadReceiptsPrivacy(const std::string& v) { privacyQuery("readreceipts", v); }
void ChatsSocket::updateGroupsAddPrivacy(const std::string& v) { privacyQuery("groupadd", v); }

void ChatsSocket::updateDefaultDisappearingMode(uint32_t duration) {
  query(node("iq", {{"xmlns", "disappearing_mode"}, {"to", kSWhatsAppNet}, {"type", "set"}},
             std::vector<BinaryNode>{node("disappearing_mode", {{"duration", std::to_string(duration)}})}));
}

// ============================================================== profile

std::optional<std::string> ChatsSocket::profilePictureUrl(const std::string& jidIn, const std::string& type,
                                                          std::optional<std::chrono::milliseconds> timeout) {
  const std::string jid = jidNormalizedUser(jidIn);
  const auto me = user();
  const bool isSelf = me && (jid == jidNormalizedUser(me->id) || (me->lid && jid == jidNormalizedUser(*me->lid)));
  BinaryNode picture = node("picture", {{"type", type}, {"query", "url"}});
  // WA Web adds the tctoken for user JIDs, never for our own picture
  if (serverProps().profilePicPrivacyToken && (isPnUser(jid) || isLidUser(jid)) && !isSelf) {
    if (auto tc = utils::buildTcTokenFromJid(jid, keys(), signalRepository().lidMapping()))
      picture.content = std::move(*tc);
  }
  const BinaryNode result =
      query(node("iq", {{"target", jid}, {"to", kSWhatsAppNet}, {"type", "get"}, {"xmlns", "w:profile:picture"}},
                 std::vector<BinaryNode>{picture}),
            timeout);
  const BinaryNode* child = binary::getChild(result, "picture");
  if (!child) return std::nullopt;
  return binary::attr(*child, "url");
}

void ChatsSocket::updateProfilePicture(const std::string& jid, const utils::MediaInput& content, int width,
                                       int height) {
  if (jid.empty())
    throw WaError(
        "Illegal no-jid profile update. Please specify either your ID or the ID of the chat you wish to update");
  const Bytes img = utils::generateProfilePicture(utils::readMediaInput(content, httpOptions()), width, height);
  const auto me = user();
  BinaryNode iq = node("iq", {{"to", kSWhatsAppNet}, {"type", "set"}, {"xmlns", "w:profile:picture"}},
                       std::vector<BinaryNode>{node("picture", {{"type", "image"}}, img)});
  if (!me || jidNormalizedUser(jid) != jidNormalizedUser(me->id)) iq.attrs["target"] = jidNormalizedUser(jid);
  query(iq);
}

void ChatsSocket::removeProfilePicture(const std::string& jid) {
  if (jid.empty())
    throw WaError(
        "Illegal no-jid profile update. Please specify either your ID or the ID of the chat you wish to update");
  const auto me = user();
  BinaryNode iq = node("iq", {{"to", kSWhatsAppNet}, {"type", "set"}, {"xmlns", "w:profile:picture"}});
  if (!me || jidNormalizedUser(jid) != jidNormalizedUser(me->id)) iq.attrs["target"] = jidNormalizedUser(jid);
  query(iq);
}

void ChatsSocket::updateProfileStatus(const std::string& status) {
  query(node("iq", {{"to", kSWhatsAppNet}, {"type", "set"}, {"xmlns", "status"}},
             std::vector<BinaryNode>{node("status", {}, Bytes(status.begin(), status.end()))}));
}

std::vector<USyncResultItem> ChatsSocket::fetchStatus(const std::vector<std::string>& jids) {
  USyncQuery q;
  q.withStatusProtocol();
  for (const auto& j : jids) q.withUser(USyncUser().withId(j));
  auto r = executeUSyncQuery(q);
  return r ? r->list : std::vector<USyncResultItem>{};
}

std::vector<USyncResultItem> ChatsSocket::fetchVerifiedNames(const std::vector<std::string>& jids) {
  USyncQuery q;
  q.withBusinessProtocol().withMode("full").withContext("background");  // whatsmeow's GetUserInfo
  for (const auto& j : jids) q.withUser(USyncUser().withId(j));
  auto r = executeUSyncQuery(q);
  return r ? r->list : std::vector<USyncResultItem>{};
}

std::vector<USyncResultItem> ChatsSocket::fetchDisappearingDuration(const std::vector<std::string>& jids) {
  USyncQuery q;
  q.withDisappearingModeProtocol();
  for (const auto& j : jids) q.withUser(USyncUser().withId(j));
  auto r = executeUSyncQuery(q);
  return r ? r->list : std::vector<USyncResultItem>{};
}

std::optional<WABusinessProfile> ChatsSocket::getBusinessProfile(const std::string& jid) {
  const BinaryNode results =
      query(node("iq", {{"to", "s.whatsapp.net"}, {"xmlns", "w:biz"}, {"type", "get"}},
                 std::vector<BinaryNode>{node("business_profile", {{"v", "244"}},
                                              std::vector<BinaryNode>{node("profile", {{"jid", jid}})})}));
  const BinaryNode* profileNode = binary::getChild(results, "business_profile");
  const BinaryNode* profile = profileNode ? binary::getChild(*profileNode, "profile") : nullptr;
  if (!profile) return std::nullopt;
  WABusinessProfile p;
  p.wid = binary::attrOr(*profile, "jid");
  if (const BinaryNode* a = binary::getChild(*profile, "address")) p.address = contentText(*a);
  if (const BinaryNode* d = binary::getChild(*profile, "description")) p.description = contentText(*d);
  if (const BinaryNode* w = binary::getChild(*profile, "website"); w && !contentText(*w).empty())
    p.website.push_back(contentText(*w));
  if (const BinaryNode* e = binary::getChild(*profile, "email")) p.email = contentText(*e);
  if (const BinaryNode* cats = binary::getChild(*profile, "categories"))
    if (const BinaryNode* c = binary::getChild(*cats, "category")) p.category = contentText(*c);
  if (const BinaryNode* hours = binary::getChild(*profile, "business_hours")) {
    p.businessHours.timezone = binary::attrOr(*hours, "timezone");
    for (const BinaryNode* cfg : binary::getChildren(*hours, "business_hours_config"))
      p.businessHours.config.emplace_back(cfg->attrs.begin(), cfg->attrs.end());
  }
  return p;
}

std::vector<BotListInfo> ChatsSocket::getBotListV2() {
  const BinaryNode resp = query(node("iq", {{"xmlns", "bot"}, {"to", kSWhatsAppNet}, {"type", "get"}},
                                     std::vector<BinaryNode>{node("bot", {{"v", "2"}})}));
  std::vector<BotListInfo> out;
  const BinaryNode* bot = binary::getChild(resp, "bot");
  if (!bot) return out;
  for (const BinaryNode* section : binary::getChildren(*bot, "section"))
    if (binary::attrOr(*section, "type") == "all")
      for (const BinaryNode* b : binary::getChildren(*section, "bot"))
        out.push_back({binary::attrOr(*b, "jid"), binary::attrOr(*b, "persona_id")});
  return out;
}

std::optional<std::string> ChatsSocket::createCallLink(const std::string& type, std::optional<int64_t> startTime) {
  BinaryNode create = node("link_create", {{"media", type}});
  if (startTime) create.content = std::vector<BinaryNode>{node("event", {{"start_time", std::to_string(*startTime)}})};
  const BinaryNode result =
      query(node("call", {{"id", generateMessageTag()}, {"to", "@call"}}, std::vector<BinaryNode>{create}));
  const BinaryNode* child = binary::getChild(result, "link_create");
  if (!child) return std::nullopt;
  return binary::attr(*child, "token");
}

// ============================================================== blocklist

BinaryNode ChatsSocket::blocklistIq() {
  return node("iq", {{"xmlns", "blocklist"}, {"to", kSWhatsAppNet}, {"type", "get"}});
}

std::vector<std::string> ChatsSocket::fetchBlocklist() { return blocklistFrom(query(blocklistIq())); }

std::vector<std::string> ChatsSocket::blocklistFrom(const BinaryNode& result) {
  std::vector<std::string> out;
  if (const BinaryNode* list = binary::getChild(result, "list"))
    for (const BinaryNode* item : binary::getChildren(*list, "item")) out.push_back(binary::attrOr(*item, "jid"));
  return out;
}

void ChatsSocket::updateBlockStatus(const std::string& jid, const std::string& action) {
  const std::string normalized = jidNormalizedUser(jid);
  std::string lid, pnJid;
  if (isLidUser(normalized) || isHostedLidUser(normalized)) {
    lid = normalized;
    if (action == "block") {
      auto pn = signalRepository().lidMapping().getPNForLID(normalized);
      if (!pn) throw WaError("Unable to resolve PN JID for LID: " + jid, 400);
      pnJid = jidNormalizedUser(*pn);
    }
  } else if (isPnUser(normalized) || isHostedPnUser(normalized)) {
    auto mapped = signalRepository().lidMapping().getLIDForPN(normalized);
    if (!mapped) throw WaError("Unable to resolve LID for PN JID: " + jid, 400);
    lid = *mapped;
    if (action == "block") pnJid = normalized;
  } else {
    throw WaError("Invalid jid: " + jid, 400);
  }
  BinaryNode item = node("item", {{"action", action}, {"jid", lid}});
  if (action == "block") item.attrs["pn_jid"] = pnJid;
  query(node("iq", {{"xmlns", "blocklist"}, {"to", kSWhatsAppNet}, {"type", "set"}}, std::vector<BinaryNode>{item}));
}

// ============================================================== props, dirty bits

BinaryNode ChatsSocket::propsIq() {
  BinaryNode props = node("props", {{"protocol", "1"}});
  if (auto hash = creds().lastPropHash) props.attrs["hash"] = *hash;
  return node("iq", {{"to", kSWhatsAppNet}, {"xmlns", "abt"}, {"type", "get"}}, std::vector<BinaryNode>{props});
}

std::map<std::string, std::string> ChatsSocket::fetchProps() { return applyProps(query(propsIq())); }

std::map<std::string, std::string> ChatsSocket::applyProps(const BinaryNode& result) {
  std::map<std::string, std::string> out;
  const BinaryNode* propsNode = binary::getChild(result, "props");
  if (propsNode) {
    if (auto hash = binary::attr(*propsNode, "hash"); hash && !hash->empty())
      updateCreds([&](auth::AuthCreds& c) { c.lastPropHash = *hash; });
    out = binary::reduceToDictionary(*propsNode, "prop");
  }
  auto flag = [&](const char* id, const char* name) -> std::optional<bool> {
    auto it = out.find(id);
    if (it == out.end()) it = out.find(name);
    if (it == out.end()) return std::nullopt;
    return it->second == "true" || it->second == "1";
  };
  std::lock_guard<std::mutex> lk(privacyMtx_);
  if (auto v = flag("10518", "privacy_token_sending_on_all_1_on_1_messages")) serverProps_.privacyTokenOn1to1 = *v;
  if (auto v = flag("9666", "profile_scraping_privacy_token_in_photo_iq")) serverProps_.profilePicPrivacyToken = *v;
  if (auto v = flag("14303", "lid_trusted_token_issue_to_lid")) serverProps_.lidTrustedTokenIssueToLid = *v;
  return out;
}

void ChatsSocket::cleanDirtyBits(const std::string& type, std::optional<int64_t> fromTimestamp) {
  log::info("clean dirty bits " + type);
  BinaryNode clean = node("clean", {{"type", type}});
  if (fromTimestamp) clean.attrs["timestamp"] = std::to_string(*fromTimestamp);
  sendNode(
      node("iq",
           {{"to", kSWhatsAppNet}, {"type", "set"}, {"xmlns", "urn:xmpp:whatsapp:dirty"}, {"id", generateMessageTag()}},
           std::vector<BinaryNode>{clean}));
}

void ChatsSocket::handleDirty(const BinaryNode& n) {
  const BinaryNode* dirty = binary::getChild(n, "dirty");
  if (!dirty) return;
  const std::string type = binary::attrOr(*dirty, "type");
  if (type == "account_sync") {
    const std::string ts = binary::attrOr(*dirty, "timestamp");
    if (ts.empty()) return;
    if (auto last = creds().lastAccountSyncTimestamp) cleanDirtyBits("account_sync", last);
    if (const auto t = parseInt(ts)) updateCreds([&](auth::AuthCreds& c) { c.lastAccountSyncTimestamp = t; });
  } else if (type == "groups") {
    // handled by GroupsSocket
  } else {
    log::info("received unknown sync " + type);
  }
}

}  // namespace wa::socket
