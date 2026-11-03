#pragma once
// Umbrella header of libbaileys-cpp: the socket (makeWASocket), its options
// and events, the auth folder, and the Baileys utilities apps use.

#include "auth/auth_state.h"        // MultiFileAuthState (useMultiFileAuthState), key stores
#include "auth/keys.h"              // SignalKeyStore, CacheableKeyStore
#include "baileys_compat.h"         // Baileys names of public constants (DEFAULT_ORIGIN, ...)
#include "binary/jid.h"             // jidEncode / jidDecode / isJidGroup / ...
#include "binary/node_utils.h"      // BinaryNode helpers
#include "config.h"                 // wa::auth::Config (SocketConfig), Browsers
#include "logger.h"                 // log levels, custom sink
#include "net/net.h"                // parseUrl, proxies/TLS (net::connect), resolveTlsCaFile
#include "socket/make_socket.h"     // makeWASocket (with calls: socket/calls.h)
#include "socket/version.h"         // fetchLatestWaWebVersion
#include "socket/ws_client.h"       // resolveTlsCaFile
#include "types/events.h"           // event structs (MessagesUpsert, ChatsUpdate, ...)
#include "utils/audio.h"            // getAudioDuration / getAudioWaveform
#include "utils/cache_store.h"      // CacheStore (Config caches), makeMemoryCacheStore
#include "utils/event_buffer.h"     // EventBatch (eventBuffer().process)
#include "utils/generics.h"         // normalizeMessageContent, getContentType, ...
#include "utils/image.h"            // extractImageThumb / extractVideoThumb / generateProfilePicture
#include "utils/link_preview.h"     // getUrlInfo
#include "utils/media.h"            // MediaInput, downloadContentFromMessage, ...
#include "utils/messages.h"         // AnyMessageContent, poll/event helpers, ...
#include "utils/proto_json.h"       // protoToJson (protobufjs-style JSON)
#include "utils/video_thumbnail.h"  // VideoThumbnailer (Config::videoThumbnailer), RawFrame
#include "voip/audio_io.h"           // wavSource / wavRecorder / pcmSink / annexBRecorder (calls)
#include "voip/call.h"               // call events and types (Config::calls)
#include "wa_error.h"               // WaError (Boom)

// What an ordinary application names, in one namespace: wa::makeWASocket, wa::Config,
// wa::CallStateChanged, ... (the full names keep working).
namespace wa {
using auth::AuthState;
using auth::Config;
using auth::MultiFileAuthState;
using socket::ConnectionUpdate;
using socket::CredsUpdate;
using socket::makeWASocket;
using socket::OfferCallOptions;
using socket::WASocketFull;
using voip::annexBRecorder;
using voip::AudioCodecPolicy;
using voip::AudioSink;
using voip::AudioSource;
using voip::CallInfo;
using voip::CallKeyframeRequest;
using voip::CallOptions;
using voip::CallPeerMuted;
using voip::CallPhase;
using voip::CallStateChanged;
using voip::CallVideoState;
using voip::pcmSink;
using voip::VideoFrame;
using voip::VideoSink;
using voip::VideoState;
using voip::wavRecorder;
using voip::wavSource;
}  // namespace wa
