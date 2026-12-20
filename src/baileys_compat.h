#pragma once
// Baileys' names for the public constants, for code ported from TypeScript
// (`DEFAULT_ORIGIN` → `kDefaultOrigin`, ...). The library itself uses the
// kCamelCase names (see "Contributing" in README.md). Included by baileys.h.
//
// Not aliased: names short enough to collide with platform macros (Baileys'
// QueryIds.CREATE / DELETE / ..., now mex::QueryIds::Create / Delete / ...).
#include "binary/jid.h"
#include "socket/socket.h"
#include "utils/chat_utils.h"
#include "utils/decode_wa_message.h"
#include "utils/media.h"
#include "utils/messages.h"
#include "utils/tc_token.h"

namespace wa::binary {
inline constexpr const char* S_WHATSAPP_NET = kSWhatsAppNet;
inline constexpr const char* STORIES_JID = kStoriesJid;
inline constexpr const char* OFFICIAL_BIZ_JID = kOfficialBizJid;
inline constexpr const char* SERVER_JID = kServerJid;
inline constexpr const char* PSA_WID = kPsaWid;
inline constexpr const char* META_AI_JID = kMetaAiJid;
// WAJIDDomains
inline constexpr int WHATSAPP = kWhatsApp;
inline constexpr int LID = kLid;
inline constexpr int HOSTED = kHosted;
inline constexpr int HOSTED_LID = kHostedLid;
}  // namespace wa::binary

namespace wa::socket {
inline constexpr uint32_t MIN_PREKEY_COUNT = kMinPreKeyCount;
inline constexpr uint32_t INITIAL_PREKEY_COUNT = kInitialPreKeyCount;
inline constexpr int UPLOAD_TIMEOUT_MS = kUploadTimeoutMs;
}  // namespace wa::socket

namespace wa::utils {
inline constexpr const char* DEF_MEDIA_HOST = kDefaultMediaHost;
inline constexpr const char* DEFAULT_ORIGIN = kDefaultOrigin;
inline constexpr const char* CALL_VIDEO_PREFIX = kCallVideoPrefix;
inline constexpr const char* CALL_AUDIO_PREFIX = kCallAudioPrefix;
inline constexpr auto WA_DEFAULT_EPHEMERAL = kWaDefaultEphemeral;
inline constexpr const char* NO_MESSAGE_FOUND_ERROR_TEXT = kNoMessageFoundErrorText;
inline constexpr const char* MISSING_KEYS_ERROR_TEXT = kMissingKeysErrorText;
inline constexpr const char* ACCOUNT_RESTRICTED_TEXT = kAccountRestrictedText;
inline constexpr const char* TC_TOKEN_INDEX_KEY = kTcTokenIndexKey;
inline constexpr int MAX_SYNC_ATTEMPTS = kMaxSyncAttempts;
}  // namespace wa::utils
