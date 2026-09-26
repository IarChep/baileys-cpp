// CPU cost of the library's bulk paths without a network: the initial
// app-state snapshot (LTHash + MACs + AES per record), media encryption and
// decryption, and the WABinary codec on a large stanza.
//
//   micro_bench [appstate|media|binary|all]
#include <chrono>
#include <cstdio>
#include <string>

#include "binary/binary.h"
#include "binary/node_utils.h"
#include "crypto/cipher.h"
#include "crypto/curve.h"
#include "utils/chat_utils.h"
#include "utils/media.h"

using namespace wa;
using binary::BinaryNode;

namespace {

using Clock = std::chrono::steady_clock;

template <class F>
double seconds(F&& f) {
  const auto t0 = Clock::now();
  f();
  return std::chrono::duration<double>(Clock::now() - t0).count();
}

void appState() {
  const std::string name = "critical_unblock_low";
  proto::Message_AppStateSyncKeyData keyData;
  keyData.set_keydata(std::string(32, 'k'));
  const std::string keyIdB64 = base64Encode(Bytes{1, 2, 3, 4, 5, 6});
  const utils::AppStateKeyFetcher fetch =
      [&](const std::string& id) -> std::optional<proto::Message_AppStateSyncKeyData> {
    if (id != keyIdB64) return std::nullopt;
    return keyData;
  };
  for (int records : {1000, 5000}) {
    proto::SyncdSnapshot snapshot;
    snapshot.mutable_version()->set_version(7);
    const Bytes keyId = base64Decode(keyIdB64);
    snapshot.mutable_keyid()->set_id(std::string(keyId.begin(), keyId.end()));
    for (int i = 0; i < records; ++i) {
      utils::ChatModification mod;
      proto::SyncActionValue_ContactAction ca;
      ca.set_fullname("Contact number " + std::to_string(i));
      ca.set_lidjid(std::to_string(88880000000 + i) + "@lid");
      mod.contact = ca;
      const auto enc = utils::encodeSyncdPatch(
          utils::chatModificationToAppPatch(mod, "1555" + std::to_string(1000000 + i) + "@s.whatsapp.net"), keyIdB64,
          utils::LTHashState{}, fetch);
      *snapshot.add_records() = enc.patch.mutations(0).record();
    }
    // the snapshot MAC over the resulting LTHash
    const auto unchecked = utils::decodeSyncdSnapshot(name, snapshot, fetch, std::nullopt, false);
    const auto keys = utils::mutationKeys(Bytes(keyData.keydata().begin(), keyData.keydata().end()));
    const Bytes mac = utils::generateSnapshotMac(unchecked.state.hash, 7, name, keys.snapshotMacKey);
    snapshot.set_mac(std::string(mac.begin(), mac.end()));

    size_t decoded = 0;
    const double s =
        seconds([&] { decoded = utils::decodeSyncdSnapshot(name, snapshot, fetch, std::nullopt).mutationMap.size(); });
    std::printf("app-state snapshot %5d records   %8.3f s  %9.0f records/s\n", records, s, decoded / s);
  }
}

void media() {
  const Bytes plain = crypto::randomBytes(64 << 20);
  utils::EncryptedMedia enc;
  double s = seconds([&] { enc = utils::encryptMedia(plain, "video"); });
  std::printf("media encrypt 64 MiB              %8.3f s  %9.1f MiB/s\n", s, 64 / s);
  const utils::MediaKeys keys = utils::getMediaKeys(enc.mediaKey, "video");
  size_t got = 0;
  s = seconds([&] {
    utils::MediaDecryptor dec(keys, [&](const uint8_t*, size_t n) { got += n; });
    for (size_t off = 0; off < enc.encrypted.size(); off += 64 * 1024)
      dec.update(std::span<const uint8_t>(enc.encrypted)
                     .subspan(off, std::min<size_t>(64 * 1024, enc.encrypted.size() - off)));
    dec.finish();
  });
  std::printf("media decrypt 64 MiB (64 KiB)     %8.3f s  %9.1f MiB/s\n", s, 64 / s);
  if (got != plain.size()) std::printf("  size mismatch!\n");
}

void codec() {
  std::vector<BinaryNode> participants;
  for (int i = 0; i < 1024; ++i)
    participants.push_back(
        binary::node("participant", {{"jid", std::to_string(88880000000 + i) + "@lid"},
                                     {"phone_number", "1555" + std::to_string(1000000 + i) + "@s.whatsapp.net"}}));
  const BinaryNode group{
      "iq",
      {{"from", "g.us"}, {"type", "result"}, {"id", "1234.5678-9"}},
      std::vector<BinaryNode>{
          BinaryNode{"group", {{"id", "120363000000000000"}, {"subject", "Big group"}}, std::move(participants)}}};
  Bytes wire;
  const int n = 200;
  double s = seconds([&] {
    for (int i = 0; i < n; ++i) wire = binary::encodeBinaryNode(group);
  });
  std::printf("encode group stanza (1024 members) %7.1f us  (%zu bytes)\n", s / n * 1e6, wire.size());
  s = seconds([&] {
    for (int i = 0; i < n; ++i) (void)binary::decodeBinaryNode(wire);
  });
  std::printf("decode group stanza (1024 members) %7.1f us\n", s / n * 1e6);

  const BinaryNode msg{
      "message",
      {{"from", "15550001111@s.whatsapp.net"},
       {"id", "3EB0C431C26A1916F4C3"},
       {"t", "1700000100"},
       {"type", "text"},
       {"notify", "Peer"}},
      std::vector<BinaryNode>{binary::node("enc", {{"v", "2"}, {"type", "msg"}}, crypto::randomBytes(120))}};
  const Bytes msgWire = binary::encodeBinaryNode(msg);
  const int m = 200000;
  s = seconds([&] {
    for (int i = 0; i < m; ++i) (void)binary::decodeBinaryNode(msgWire);
  });
  std::printf("decode message stanza              %7.2f us\n", s / m * 1e6);
  s = seconds([&] {
    for (int i = 0; i < m; ++i) (void)binary::encodeBinaryNode(msg);
  });
  std::printf("encode message stanza              %7.2f us\n", s / m * 1e6);
}

}  // namespace

int main(int argc, char** argv) {
  const std::string what = argc > 1 ? argv[1] : "all";
  std::printf("curve backend: %s\n", crypto::curveBackend());
  if (what == "appstate" || what == "all") appState();
  if (what == "media" || what == "all") media();
  if (what == "binary" || what == "all") codec();
  return 0;
}
