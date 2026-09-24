// M3: media crypto against vectors produced by Baileys
// (tests/interop/gen_messages.mjs -> messages_vectors.json, "media").
#include <gtest/gtest.h>

#include <fstream>
#include <random>
#include <sstream>

#include "binary/node_utils.h"
#include "crypto/cipher.h"
#include "json.h"
#include "utils/media.h"
#include "utils/messages.h"
#include "wa_error.h"

using namespace wa;
using binary::BinaryNode;

namespace {

const json::Doc& vectors() {
  static json::Doc doc([] {
    std::ifstream f(std::string(WA_INTEROP_DIR) + "/messages_vectors.json");
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
  }());
  return doc;
}
yyjson_val* M(const char* key) { return json::get(json::get(vectors().root(), "media"), key); }
std::string str(yyjson_val* o, const char* k) { return json::getString(json::get(o, k)); }
Bytes b64(const std::string& s) { return base64Decode(s); }

// gen_messages.mjs plainOf(n, seed): sha256(`${seed}-${i}`) blocks
Bytes plainOf(size_t n, const std::string& seed) {
  Bytes out;
  for (int i = 0; out.size() < n; i++) {
    const std::string s = seed + "-" + std::to_string(i);
    const Bytes h = crypto::sha256(Bytes(s.begin(), s.end()));
    out.insert(out.end(), h.begin(), h.end());
  }
  out.resize(n);
  return out;
}

BinaryNode nodeFromJson(yyjson_val* v) {
  BinaryNode n;
  n.tag = json::getString(json::get(v, "tag"));
  json::forEachMember(json::get(v, "attrs"), [&](std::string_view k, yyjson_val* a) {
    if (yyjson_is_str(a)) n.attrs[std::string(k)] = json::getString(a);
  });
  yyjson_val* content = json::get(v, "content");
  if (yyjson_is_arr(content)) {
    std::vector<BinaryNode> kids;
    json::forEachElement(content, [&](yyjson_val* c) { kids.push_back(nodeFromJson(c)); });
    n.content = std::move(kids);
  } else if (yyjson_is_obj(content)) {
    n.content = json::getBuffer(content);
  }
  return n;
}

// Feeds `enc` to a decryptor in random-sized pieces.
Bytes decryptChunked(const Bytes& enc, const utils::MediaKeys& keys, uint64_t start, uint64_t end,
                     std::mt19937& rng, size_t offset = 0) {
  Bytes out;
  utils::MediaDecryptor dec(keys, [&](const uint8_t* d, size_t n) { out.insert(out.end(), d, d + n); }, start, end);
  size_t i = offset;
  std::uniform_int_distribution<size_t> step(1, 5000);
  const size_t limit = enc.size();
  while (i < limit) {
    const size_t n = std::min(step(rng), limit - i);
    dec.update(enc.data() + i, n);
    i += n;
  }
  dec.finish();
  return out;
}

}  // namespace

TEST(Media, KeysMatchBaileys) {
  json::forEachElement(M("keys"), [&](yyjson_val* c) {
    const auto keys = utils::getMediaKeys(b64(str(c, "mediaKey")), str(c, "type"));
    EXPECT_EQ(base64Encode(keys.iv), str(c, "iv")) << str(c, "type");
    EXPECT_EQ(base64Encode(keys.cipherKey), str(c, "cipherKey"));
    EXPECT_EQ(base64Encode(keys.macKey), str(c, "macKey"));
  });
  EXPECT_THROW(utils::getMediaKeys(Bytes(32, 1), "nonsense"), WaError);
  EXPECT_THROW(utils::getMediaKeys({}, "image"), WaError);
}

TEST(Media, EncryptionIsByteIdenticalAndDecrypts) {
  std::mt19937 rng(42);
  json::forEachElement(M("encrypted"), [&](yyjson_val* c) {
    const std::string type = str(c, "type");
    SCOPED_TRACE(type);
    const Bytes plain = plainOf(json::getInt(json::get(c, "length")), str(c, "seed"));
    const Bytes expected = b64(str(c, "encrypted"));
    const utils::EncryptedMedia enc = utils::encryptMedia(plain, type, b64(str(c, "mediaKey")));
    EXPECT_EQ(enc.encrypted, expected);
    EXPECT_EQ(base64Encode(enc.fileSha256), str(c, "fileSha256"));
    EXPECT_EQ(base64Encode(enc.fileEncSha256), str(c, "fileEncSha256"));
    EXPECT_EQ(base64Encode(enc.mac), str(c, "mac"));
    EXPECT_EQ(enc.fileLength, static_cast<uint64_t>(json::getInt(json::get(c, "fileLength"))));

    const auto keys = utils::getMediaKeys(enc.mediaKey, type);
    EXPECT_EQ(decryptChunked(expected, keys, 0, 0, rng), plain);

    // a flipped bit anywhere is caught by the MAC (or the padding)
    if (!expected.empty()) {
      Bytes bad = expected;
      bad[bad.size() / 2] ^= 1;
      EXPECT_ANY_THROW(decryptChunked(bad, keys, 0, 0, rng));
    }
  });
}

TEST(Media, RangedDownloadsDecryptTheRightBytes) {
  std::mt19937 rng(7);
  const Bytes plain = plainOf(70001, "range");
  const utils::EncryptedMedia enc = utils::encryptMedia(plain, "video");
  const auto keys = utils::getMediaKeys(enc.mediaKey, "video");
  const std::vector<std::pair<uint64_t, uint64_t>> ranges = {
      {1, 0}, {15, 0}, {16, 0}, {17, 100}, {1000, 1001}, {4096, 8192}, {69990, 0}, {0, 33}, {0, 70001}, {12345, 67890}};
  for (auto [start, end] : ranges) {
    SCOPED_TRACE(std::to_string(start) + "-" + std::to_string(end));
    utils::MediaDecryptor probe(keys, [](const uint8_t*, size_t) {}, start, end);
    // what a server returns for the Range header the decryptor asks for
    const std::string range = probe.rangeHeader();
    uint64_t from = 0, to = enc.encrypted.size();
    if (!range.empty()) {
      const auto dash = range.find('-');
      from = std::stoull(range.substr(6, dash - 6));
      if (dash + 1 < range.size()) to = std::min<uint64_t>(std::stoull(range.substr(dash + 1)) + 1, to);
    }
    const Bytes served(enc.encrypted.begin() + from, enc.encrypted.begin() + to);
    const Bytes got = decryptChunked(served, keys, start, end, rng);
    const uint64_t stop = end ? end : plain.size();
    EXPECT_EQ(got, Bytes(plain.begin() + start, plain.begin() + stop));
  }
}

TEST(Media, UploadTokenAndUrls) {
  json::forEachElement(M("uploadToken"), [&](yyjson_val* c) {
    EXPECT_EQ(utils::encodeBase64EncodedStringForUpload(str(c, "b64")), str(c, "token"));
  });
  EXPECT_EQ(utils::getUrlFromDirectPath("/v/t62/x"), "https://mmg.whatsapp.net/v/t62/x");
  EXPECT_EQ(utils::mediaPath("sticker"), "/mms/image");
  EXPECT_EQ(utils::mediaPath("md-msg-hist"), "/mms/md-app-state");
}

TEST(Media, RetryRequestAndNotificationMatchBaileys) {
  yyjson_val* req = M("retryRequest");
  const BinaryNode node = nodeFromJson(json::get(req, "node"));
  const Bytes mediaKey = b64(str(req, "mediaKey"));
  const BinaryNode* enc = binary::getChild(node, "encrypt");
  ASSERT_TRUE(enc);
  // Baileys' request decrypts with our retry key and carries the stanza id
  const Bytes plain = crypto::aesGcmDecrypt(*binary::getChildBuffer(*enc, "enc_p"), utils::getMediaRetryKey(mediaKey),
                                            *binary::getChildBuffer(*enc, "enc_iv"), Bytes{'M', 'E', 'D', 'I', 'A', '1'});
  proto::ServerErrorReceipt recp;
  ASSERT_TRUE(recp.ParseFromArray(plain.data(), static_cast<int>(plain.size())));
  EXPECT_EQ(recp.stanzaid(), "MEDIA1");

  // ours has the same shape
  WAMessageKey key;
  key.remoteJid = "15551234567@s.whatsapp.net";
  key.fromMe = true;
  key.id = "MEDIA1";
  const BinaryNode mine = utils::encryptMediaRetryRequest(key, mediaKey, "15550001111:7@s.whatsapp.net");
  EXPECT_EQ(mine.attrs, node.attrs);
  EXPECT_EQ(binary::getChild(mine, "rmr")->attrs, binary::getChild(node, "rmr")->attrs);

  yyjson_val* data = M("retryData");
  const auto notif = utils::decryptMediaRetryData(b64(str(data, "ciphertext")), b64(str(data, "iv")),
                                                  b64(str(data, "mediaKey")), str(data, "id"));
  EXPECT_EQ(notif.directpath(), str(data, "directPath"));
  EXPECT_EQ(notif.result(), json::getInt(json::get(data, "result")));
  EXPECT_EQ(utils::getStatusCodeForMediaRetry(proto::MediaRetryNotification_ResultType_NOT_FOUND), 404);

  // the notification node round-trips through decodeMediaRetryNode
  BinaryNode n = binary::node(
      "notification", {{"id", "MEDIA1"}, {"type", "mediaretry"}},
      std::vector<BinaryNode>{binary::node("encrypt", {},
                                           std::vector<BinaryNode>{binary::node("enc_p", {}, b64(str(data, "ciphertext"))),
                                                                   binary::node("enc_iv", {}, b64(str(data, "iv")))}),
                              binary::node("rmr", {{"jid", key.remoteJid}, {"from_me", "true"}})});
  const auto u = utils::decodeMediaRetryNode(n);
  EXPECT_EQ(u.key.id, "MEDIA1");
  EXPECT_TRUE(u.key.fromMe);
  ASSERT_TRUE(u.ciphertext && u.iv);
  EXPECT_FALSE(u.error);
  n.content = std::vector<BinaryNode>{binary::node("rmr", {{"jid", key.remoteJid}}), binary::node("error", {{"code", "2"}})};
  const auto e = utils::decodeMediaRetryNode(n);
  ASSERT_TRUE(e.error);
  EXPECT_EQ(e.errorCode, 404);
}

TEST(Media, MediaContentOfMessages) {
  proto::Message m;
  auto* img = m.mutable_ephemeralmessage()->mutable_message()->mutable_imagemessage();
  img->set_directpath("/v/x");
  img->set_mediakey(std::string(32, 'k'));
  img->set_mimetype("image/png");
  img->set_filesha256(std::string(32, 's'));
  const auto c = utils::getMediaContent(m);
  ASSERT_TRUE(c);
  EXPECT_EQ(c->mediaType, "image");
  EXPECT_EQ(c->contentType, "imageMessage");
  EXPECT_EQ(c->downloadable.directPath, "/v/x");
  EXPECT_EQ(c->downloadable.mediaKey, Bytes(32, 'k'));
  EXPECT_EQ(utils::extensionForMediaMessage(m.ephemeralmessage().message()), "png");
  EXPECT_EQ(utils::mediaMessageSHA256B64(m), base64Encode(Bytes(32, 's')));

  proto::Message doc;
  doc.mutable_documentwithcaptionmessage()->mutable_message()->mutable_documentmessage()->set_directpath("/d");
  EXPECT_EQ(utils::getMediaContent(doc)->mediaType, "document");

  proto::Message link;  // link preview with an uploaded HQ thumbnail
  link.mutable_extendedtextmessage()->set_text("https://x");
  link.mutable_extendedtextmessage()->set_thumbnaildirectpath("/thumb");
  EXPECT_EQ(utils::getMediaContent(link)->mediaType, "thumbnail-link");

  proto::Message text;
  text.set_conversation("hi");
  EXPECT_FALSE(utils::getMediaContent(text));
  EXPECT_THROW(utils::assertMediaContent(text), WaError);
}

TEST(Media, PrepareMediaMessageUploadsEncryptedData) {
  Bytes uploaded;
  std::string uploadedType, uploadedHash;
  utils::MessageGenerationOptions opts;
  opts.upload = [&](const Bytes& data, const utils::MediaType& type, const std::string& hash) {
    uploaded = data;
    uploadedType = type;
    uploadedHash = hash;
    return utils::MediaUploadResult{"https://mmg.whatsapp.net/v/abc", "/v/abc", "", 0, ""};
  };
  utils::AnyMessageContent content;
  utils::MediaMessageInput doc;
  doc.media = utils::MediaInput::fromBytes(plainOf(5000, "doc"));
  doc.caption = "the report";
  content.document = doc;
  const proto::Message m = utils::generateWAMessageContent(content, opts);
  const auto& d = m.documentmessage();
  EXPECT_EQ(uploadedType, "document");
  EXPECT_EQ(d.url(), "https://mmg.whatsapp.net/v/abc");
  EXPECT_EQ(d.directpath(), "/v/abc");
  EXPECT_EQ(d.mimetype(), "application/pdf");
  EXPECT_EQ(d.filename(), "file");
  EXPECT_EQ(d.caption(), "the report");
  EXPECT_EQ(d.filelength(), 5000u);
  EXPECT_EQ(d.mediakey().size(), 32u);
  EXPECT_GT(d.mediakeytimestamp(), 0);
  EXPECT_EQ(uploadedHash, base64Encode(crypto::sha256(uploaded)));
  EXPECT_EQ(d.fileencsha256(), std::string(reinterpret_cast<const char*>(crypto::sha256(uploaded).data()), 32));
  // what was uploaded decrypts back to the document
  std::mt19937 rng(1);
  const auto keys = utils::getMediaKeys(Bytes(d.mediakey().begin(), d.mediakey().end()), "document");
  EXPECT_EQ(decryptChunked(uploaded, keys, 0, 0, rng), plainOf(5000, "doc"));

  // voice note + round video
  utils::AnyMessageContent voice;
  utils::MediaMessageInput a;
  a.media = utils::MediaInput::fromBytes(Bytes(100, 1));
  a.ptt = true;
  a.seconds = 3;
  voice.audio = a;
  const proto::Message vm = utils::generateWAMessageContent(voice, opts);
  EXPECT_TRUE(vm.audiomessage().ptt());
  EXPECT_EQ(vm.audiomessage().seconds(), 3u);
  EXPECT_EQ(vm.audiomessage().mimetype(), "audio/ogg; codecs=opus");
  utils::AnyMessageContent ptv;
  utils::MediaMessageInput v;
  v.media = utils::MediaInput::fromBytes(Bytes(100, 2));
  v.ptv = true;
  ptv.video = v;
  EXPECT_TRUE(utils::generateWAMessageContent(ptv, opts).has_ptvmessage());

  // newsletters get the plain file (keyed by its sha256)
  opts.jid = "120363111111111111@newsletter";
  utils::AnyMessageContent img;
  utils::MediaMessageInput i;
  i.media = utils::MediaInput::fromBytes(Bytes(64, 3));
  img.image = i;
  const proto::Message nm = utils::generateWAMessageContent(img, opts);
  EXPECT_EQ(uploaded, Bytes(64, 3));
  EXPECT_FALSE(nm.imagemessage().has_mediakey());
  EXPECT_EQ(uploadedHash, base64Encode(crypto::sha256(Bytes(64, 3))));
}
