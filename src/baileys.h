#pragma once
// Umbrella header of libbaileys-cpp: the socket (makeWASocket), its options
// and events, the auth folder, and the Baileys utilities apps use.

#include "auth/auth_state.h"          // MultiFileAuthState (useMultiFileAuthState), key stores
#include "auth/keys.h"                // SignalKeyStore, CacheableKeyStore
#include "binary/jid.h"               // jidEncode / jidDecode / isJidGroup / ...
#include "binary/node_utils.h"        // BinaryNode helpers
#include "config.h"                   // wa::auth::Config (SocketConfig), Browsers
#include "logger.h"                   // log levels, custom sink
#include "net/net.h"                  // parseUrl, proxies/TLS (net::connect), resolveTlsCaFile
#include "socket/make_socket.h"       // makeWASocket
#include "socket/version.h"           // fetchLatestWaWebVersion
#include "socket/ws_client.h"         // resolveTlsCaFile
#include "types/events.h"             // event structs (MessagesUpsert, ChatsUpdate, ...)
#include "utils/audio.h"              // getAudioDuration / getAudioWaveform
#include "utils/cache_store.h"        // CacheStore (Config caches), makeMemoryCacheStore
#include "utils/event_buffer.h"       // EventBatch (eventBuffer().process)
#include "utils/generics.h"           // normalizeMessageContent, getContentType, ...
#include "utils/image.h"              // extractImageThumb / extractVideoThumb / generateProfilePicture
#include "utils/link_preview.h"       // getUrlInfo
#include "utils/media.h"              // MediaInput, downloadContentFromMessage, ...
#include "utils/messages.h"           // AnyMessageContent, poll/event helpers, ...
#include "utils/proto_json.h"         // protoToJson (protobufjs-style JSON)
#include "utils/video_thumbnail.h"    // VideoThumbnailer (Config::videoThumbnailer), RawFrame
#include "wa_error.h"                 // WaError (Boom)
#include "baileys_compat.h"           // Baileys names of public constants (DEFAULT_ORIGIN, ...)
