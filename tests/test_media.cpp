// M3: media crypto against vectors produced by Baileys
// (tests/interop/gen_messages.mjs -> messages_vectors.json, "media").
#include <gtest/gtest.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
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
  static json::Doc doc = json::Doc::parse([] {
    std::ifstream f(std::string(WA_INTEROP_DIR) + "/messages_vectors.json");
    std::stringstream ss;
    ss << f.rdbuf();
    return ss.str();
  }()).value();
  return doc;
}
yyjson_val* M(const char* key) { return json::get(json::get(vectors().root(), "media"), key); }
std::string str(yyjson_val* o, const char* k) { return json::getString(json::get(o, k)).value(); }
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
  n.tag = json::getString(json::get(v, "tag")).value();
  json::forEachMember(json::get(v, "attrs"), [&](std::string_view k, yyjson_val* a) {
    if (yyjson_is_str(a)) n.attrs[std::string(k)] = json::getString(a).value();
  });
  yyjson_val* content = json::get(v, "content");
  if (yyjson_is_arr(content)) {
    std::vector<BinaryNode> kids;
    json::forEachElement(content, [&](yyjson_val* c) { kids.push_back(nodeFromJson(c)); });
    n.content = std::move(kids);
  } else if (yyjson_is_obj(content)) {
    n.content = json::getBuffer(content).value();
  }
  return n;
}

// Feeds `enc` to a decryptor in random-sized pieces.
Bytes decryptChunked(const Bytes& enc, const utils::MediaKeys& keys, uint64_t start, uint64_t end, std::mt19937& rng,
                     size_t offset = 0) {
  Bytes out;
  utils::MediaDecryptor dec(keys, [&](const uint8_t* d, size_t n) { out.insert(out.end(), d, d + n); }, start, end);
  size_t i = offset;
  std::uniform_int_distribution<size_t> step(1, 5000);
  const size_t limit = enc.size();
  while (i < limit) {
    const size_t n = std::min(step(rng), limit - i);
    dec.update({enc.data() + i, n});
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
  EXPECT_THROW((void)utils::getMediaKeys(Bytes(32, 1), "nonsense"), WaError);
  EXPECT_THROW((void)utils::getMediaKeys({}, "image"), WaError);
}

TEST(Media, EncryptionIsByteIdenticalAndDecrypts) {
  std::mt19937 rng(42);
  json::forEachElement(M("encrypted"), [&](yyjson_val* c) {
    const std::string type = str(c, "type");
    SCOPED_TRACE(type);
    const Bytes plain = plainOf(json::getInt(json::get(c, "length")).value(), str(c, "seed"));
    const Bytes expected = b64(str(c, "encrypted"));
    const utils::EncryptedMedia enc = utils::encryptMedia(plain, type, b64(str(c, "mediaKey")));
    EXPECT_EQ(enc.encrypted, expected);
    EXPECT_EQ(base64Encode(enc.fileSha256), str(c, "fileSha256"));
    EXPECT_EQ(base64Encode(enc.fileEncSha256), str(c, "fileEncSha256"));
    EXPECT_EQ(base64Encode(enc.mac), str(c, "mac"));
    EXPECT_EQ(enc.fileLength, static_cast<uint64_t>(json::getInt(json::get(c, "fileLength")).value()));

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

// Baileys' downloadContentFromMessage: a url on the media host is used as it
// is (new "/o1/v/t24/..." links: the directPath lacks the "/o1" and answers 400),
// otherwise the directPath on the (overridable) host.
TEST(Media, DownloadUrlPrefersAMediaHostUrl) {
  utils::DownloadableMessage m;
  m.directPath = "/v/t24/f2/m233/AQN?ccb=9-4&oe=1";
  m.url = "https://mmg.whatsapp.net/o1/v/t24/f2/m233/AQN?ccb=9-4&oe=1&_nc_sid=e6";
  EXPECT_EQ(utils::mediaDownloadUrl(m, {}), m.url);
  m.url = "https://example.com/elsewhere";  // not the media host: its directPath, on its host
  EXPECT_EQ(utils::mediaDownloadUrl(m, {}), "https://example.com/v/t24/f2/m233/AQN?ccb=9-4&oe=1");
  m.url = "https://mmg.whatsapp.net/o1/v/t24/x";
  utils::MediaDownloadOptions local;  // tests: a host and scheme of their own
  local.host = "127.0.0.1:8080";
  local.scheme = "http";
  EXPECT_EQ(utils::mediaDownloadUrl(m, local), "http://127.0.0.1:8080/v/t24/f2/m233/AQN?ccb=9-4&oe=1");
  m.directPath.clear();
  EXPECT_EQ(utils::mediaDownloadUrl(m, {}), m.url);
}

TEST(Media, RetryRequestAndNotificationMatchBaileys) {
  yyjson_val* req = M("retryRequest");
  const BinaryNode node = nodeFromJson(json::get(req, "node"));
  const Bytes mediaKey = b64(str(req, "mediaKey"));
  const BinaryNode* enc = binary::getChild(node, "encrypt");
  ASSERT_TRUE(enc);
  // Baileys' request decrypts with our retry key and carries the stanza id
  const Bytes plain =
      crypto::aesGcmDecrypt(*binary::getChildBuffer(*enc, "enc_p"), utils::getMediaRetryKey(mediaKey),
                            *binary::getChildBuffer(*enc, "enc_iv"), Bytes{'M', 'E', 'D', 'I', 'A', '1'}).value();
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
  EXPECT_EQ(notif.result(), json::getInt(json::get(data, "result")).value());
  EXPECT_EQ(utils::getStatusCodeForMediaRetry(proto::MediaRetryNotification_ResultType_NOT_FOUND), 404);

  // the notification node round-trips through decodeMediaRetryNode
  BinaryNode n =
      binary::node("notification", {{"id", "MEDIA1"}, {"type", "mediaretry"}},
                   std::vector<BinaryNode>{
                       binary::node("encrypt", {},
                                    std::vector<BinaryNode>{binary::node("enc_p", {}, b64(str(data, "ciphertext"))),
                                                            binary::node("enc_iv", {}, b64(str(data, "iv")))}),
                       binary::node("rmr", {{"jid", key.remoteJid}, {"from_me", "true"}})});
  const auto u = utils::decodeMediaRetryNode(n);
  EXPECT_EQ(u.key.id, "MEDIA1");
  EXPECT_TRUE(u.key.fromMe);
  ASSERT_TRUE(u.ciphertext && u.iv);
  EXPECT_FALSE(u.error);
  n.content =
      std::vector<BinaryNode>{binary::node("rmr", {{"jid", key.remoteJid}}), binary::node("error", {{"code", "2"}})};
  const auto e = utils::decodeMediaRetryNode(n);
  ASSERT_TRUE(e.error);
  EXPECT_EQ(e.errorCode, 404);
}

// Old media: the CDN answers 403 once a link's `oe` (hex unix seconds) has
// passed; only then, or on 404/410, is a re-upload worth asking for.
TEST(Media, ReuploadNeededForGoneOrExpiredLinks) {
  const int64_t now = 0x6A000000;
  const std::string base = "https://mmg.whatsapp.net/v/t62.7118-24/12345_67890.enc?ccb=11-4&oh=01_Q5Aa&";
  EXPECT_EQ(utils::mediaUrlExpiry(base + "oe=69FFFFFF&_nc_sid=5e03e0"), 0x69FFFFFF);
  EXPECT_EQ(utils::mediaUrlExpiry(base + "oe=6a0000ff"), 0x6A0000FF);
  EXPECT_EQ(utils::mediaUrlExpiry(base + "o%65=69FFFFFF"), 0x69FFFFFF);  // percent-encoded name
  EXPECT_EQ(utils::mediaUrlExpiry(base + "oe=69FFFFFF#oe=1"), 0x69FFFFFF);
  EXPECT_FALSE(utils::mediaUrlExpiry(base + "oe=0x69FFFFFF"));            // prefix
  EXPECT_FALSE(utils::mediaUrlExpiry(base + "oe=69FFFFFF&oe=6A0000FF"));  // repeated
  EXPECT_FALSE(utils::mediaUrlExpiry(base + "oe="));
  EXPECT_FALSE(utils::mediaUrlExpiry(base + "oe=-1"));
  EXPECT_FALSE(utils::mediaUrlExpiry(base + "OE=69FFFFFF"));  // the name is case-sensitive
  EXPECT_FALSE(utils::mediaUrlExpiry(base + "noe=69FFFFFF"));
  EXPECT_FALSE(utils::mediaUrlExpiry("https://mmg.whatsapp.net/v/x.enc#oe=69FFFFFF"));  // fragment only
  EXPECT_FALSE(utils::mediaUrlExpiry("/v/t62.7118-24/12345.enc"));

  const std::string expired = base + "oe=69FFFFFF", valid = base + "oe=6A0000FF";
  EXPECT_TRUE(utils::mediaReuploadRequired(404, valid, now));
  EXPECT_TRUE(utils::mediaReuploadRequired(410, valid, now));
  EXPECT_TRUE(utils::mediaReuploadRequired(403, expired, now));
  EXPECT_FALSE(utils::mediaReuploadRequired(403, valid, now));  // forbidden for another reason
  EXPECT_FALSE(utils::mediaReuploadRequired(403, base, now));
  EXPECT_FALSE(utils::mediaReuploadRequired(500, expired, now));
  EXPECT_FALSE(utils::mediaReuploadRequired(401, expired, now));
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
  EXPECT_THROW((void)utils::assertMediaContent(text), WaError);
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

// ---------------------------------------------------------------- thumbnails, audio duration

#include "config.h"
#include "utils/audio.h"
#include "utils/image.h"
#include "utils/video_thumbnail.h"

#include <stb_image.h>

#include <array>
#include <cmath>
#include <tuple>

namespace {
// A 24-bit BMP of w x h pixels.
Bytes makeBmp(int w, int h) {
  const int row = (w * 3 + 3) & ~3;
  const uint32_t size = 54 + row * h;
  Bytes b(size, 0);
  auto le = [&](size_t off, uint32_t v, int n) {
    for (int i = 0; i < n; ++i) b[off + i] = uint8_t(v >> (8 * i));
  };
  b[0] = 'B';
  b[1] = 'M';
  le(2, size, 4);
  le(10, 54, 4);
  le(14, 40, 4);
  le(18, w, 4);
  le(22, h, 4);
  le(26, 1, 2);
  le(28, 24, 2);
  for (int y = 0; y < h; ++y)
    for (int x = 0; x < w; ++x) {
      uint8_t* p = &b[54 + y * row + x * 3];
      p[0] = uint8_t(x);
      p[1] = uint8_t(y);
      p[2] = 128;
    }
  return b;
}
}  // namespace

TEST(Image, ThumbnailsAndProfilePictures) {
  const Bytes bmp = makeBmp(400, 300);
  const utils::ImageThumb thumb = utils::extractImageThumb(bmp);
  EXPECT_EQ(thumb.width, 400);
  EXPECT_EQ(thumb.height, 300);
  ASSERT_GE(thumb.jpeg.size(), 3u);
  EXPECT_EQ(thumb.jpeg[0], 0xff);
  EXPECT_EQ(thumb.jpeg[1], 0xd8);                                        // JPEG
  const utils::ImageThumb again = utils::extractImageThumb(thumb.jpeg);  // the thumbnail itself
  EXPECT_EQ(again.width, 32);
  EXPECT_EQ(again.height, 24);  // aspect kept

  const Bytes pic = utils::generateProfilePicture(bmp);
  const utils::ImageThumb picInfo = utils::extractImageThumb(pic);
  EXPECT_EQ(picInfo.width, 640);
  EXPECT_EQ(picInfo.height, 640);
  EXPECT_THROW((void)utils::extractImageThumb(Bytes{1, 2, 3}), WaError);
}

// Baileys runs ffmpeg for video thumbnails; so does the port. Skipped when
// ffmpeg is not installed.
namespace {
bool haveFfmpeg() { return std::system("ffmpeg -version >/dev/null 2>&1") == 0; }

// A short clip made by ffmpeg: `codec` for the video (libx264 = H.264),
// optionally with an AAC audio track (which thumbnailers must ignore).
Bytes makeClip(const std::string& name, const std::string& codec, bool audio, const std::string& ext = ".mp4") {
  const auto path = std::filesystem::temp_directory_path() / ("baileys-test-" + name + ext);
  std::string cmd = "ffmpeg -loglevel error -y -f lavfi -i testsrc=size=160x120:rate=5";
  if (audio) cmd += " -f lavfi -i sine=frequency=440 -shortest -c:a aac";
  cmd += " -t 1 -c:v " + codec + " -pix_fmt yuv420p '" + path.string() + "'";
  if (std::system(cmd.c_str()) != 0) return {};
  std::ifstream f(path, std::ios::binary);
  Bytes out((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
  std::filesystem::remove(path);
  return out;
}

// The first frame as ffmpeg decodes it, RGB24 at 160x120.
std::string referenceFrame(const Bytes& clip) {
  const auto in = std::filesystem::temp_directory_path() / "baileys-test-ref.mp4";
  const auto out = std::filesystem::temp_directory_path() / "baileys-test-ref.rgb";
  std::ofstream(in, std::ios::binary).write(reinterpret_cast<const char*>(clip.data()), clip.size());
  const std::string cmd =
      "ffmpeg -loglevel error -y -i '" + in.string() + "' -vframes 1 -f rawvideo -pix_fmt rgb24 '" + out.string() + "'";
  std::string rgb;
  if (std::system(cmd.c_str()) == 0) {
    std::ifstream f(out, std::ios::binary);
    rgb.assign((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
  }
  std::filesystem::remove(in);
  std::filesystem::remove(out);
  return rgb;
}

std::vector<uint8_t> decodeRgb(const Bytes& jpeg, int& w, int& h) {
  int n = 0;
  unsigned char* px = stbi_load_from_memory(jpeg.data(), static_cast<int>(jpeg.size()), &w, &h, &n, 3);
  std::vector<uint8_t> out(px, px + (px ? static_cast<size_t>(w) * h * 3 : 0));
  stbi_image_free(px);
  return out;
}

// Median absolute difference: small for the same picture (JPEG noise only),
// large for swapped channels or a wrong frame.
int medianDiff(const std::vector<uint8_t>& a, const std::string& b) {
  std::vector<int> d;
  for (size_t i = 0; i < a.size() && i < b.size(); ++i) d.push_back(std::abs(int(a[i]) - int(uint8_t(b[i]))));
  if (d.empty()) return 255;
  std::nth_element(d.begin(), d.begin() + d.size() / 2, d.end());
  return d[d.size() / 2];
}

utils::MessageGenerationOptions uploadOnly() {
  utils::MessageGenerationOptions opts;
  opts.upload = [](const Bytes&, const utils::MediaType&, const std::string&) {
    return utils::MediaUploadResult{"https://mmg.whatsapp.net/x", "/x"};
  };
  return opts;
}
}  // namespace

// Baileys runs ffmpeg for video thumbnails; so does the ffmpeg thumbnailer.
TEST(VideoThumbnail, Ffmpeg) {
  EXPECT_FALSE(utils::extractVideoThumb(Bytes{1, 2, 3}, 32, "/nonexistent/ffmpeg").has_value());
  if (!haveFfmpeg()) GTEST_SKIP() << "ffmpeg not installed";
  const Bytes video = makeClip("h264", "libx264", true);
  ASSERT_FALSE(video.empty());
  const auto thumb = utils::extractVideoThumb(video);
  ASSERT_TRUE(thumb.has_value());
  const utils::ImageThumb info = utils::extractImageThumb(*thumb);
  EXPECT_EQ(info.width, 32);
  EXPECT_EQ(info.height, 24);                                          // scale=32:-1 keeps the aspect
  EXPECT_FALSE(utils::extractVideoThumb(Bytes{1, 2, 3}).has_value());  // not a video

  auto ffmpeg = utils::makeFfmpegVideoThumbnailer();
  const auto big = ffmpeg->thumbnail(utils::VideoSource{video, ""}, 160);
  ASSERT_TRUE(big.has_value());
  int w = 0, h = 0;
  EXPECT_LE(medianDiff(decodeRgb(*big, w, h), referenceFrame(video)), 3);

  // prepareWAMessageMedia fills videoMessage.jpegThumbnail through the thumbnailer
  utils::MediaMessageInput in;
  in.media = utils::MediaInput::fromBytes(video);
  utils::MessageGenerationOptions opts = uploadOnly();
  opts.videoThumbnailer = ffmpeg;
  EXPECT_EQ(utils::prepareWAMessageMedia(in, "video", opts).videomessage().jpegthumbnail(),
            std::string(thumb->begin(), thumb->end()));
  opts.videoThumbnailer = nullptr;  // none: no thumbnail, still sent
  EXPECT_FALSE(utils::prepareWAMessageMedia(in, "video", opts).videomessage().has_jpegthumbnail());
}

TEST(VideoThumbnail, GStreamer) {
  auto gst = utils::makeGStreamerVideoThumbnailer();
  if (!gst) GTEST_SKIP() << "built without BAILEYS_WITH_GSTREAMER";
  EXPECT_FALSE(gst->thumbnail(utils::VideoSource{Bytes{1, 2, 3, 4}, ""}, 32).has_value());  // not a video
  if (!haveFfmpeg()) GTEST_SKIP() << "ffmpeg not installed (makes the test clips)";
  for (auto [name, codec, ext] : {std::tuple{"h264+aac", "libx264", ".mp4"}, std::tuple{"mpeg4", "mpeg4", ".mp4"},
                                  std::tuple{"vp9", "libvpx-vp9", ".webm"}}) {
    SCOPED_TRACE(name);
    const Bytes clip = makeClip(name, codec, std::string(ext) == ".mp4" && std::string(codec) == "libx264", ext);
    if (clip.empty()) continue;  // this ffmpeg lacks the encoder
    const auto small = gst->thumbnail(utils::VideoSource{clip, ""}, 32);
    ASSERT_TRUE(small.has_value());
    const utils::ImageThumb info = utils::extractImageThumb(*small);
    EXPECT_EQ(info.width, 32);
    EXPECT_EQ(info.height, 24);
    const auto full = gst->thumbnail(utils::VideoSource{clip, ""}, 160);
    ASSERT_TRUE(full.has_value());
    int w = 0, h = 0;
    EXPECT_LE(medianDiff(decodeRgb(*full, w, h), referenceFrame(clip)), 3);  // right frame, right colours
  }
}

TEST(VideoThumbnail, PixelFormatsToJpeg) {
  // 64x32: left half red, right half blue, every format of RawFrame
  const int W = 64, H = 32;
  auto color = [&](int x) { return x < W / 2 ? std::array<int, 3>{230, 20, 20} : std::array<int, 3>{20, 20, 230}; };
  auto yuv = [](std::array<int, 3> c) {  // BT.601 limited range
    const int y = ((66 * c[0] + 129 * c[1] + 25 * c[2] + 128) >> 8) + 16;
    const int u = ((-38 * c[0] - 74 * c[1] + 112 * c[2] + 128) >> 8) + 128;
    const int v = ((112 * c[0] - 94 * c[1] - 18 * c[2] + 128) >> 8) + 128;
    return std::array<int, 3>{y, u, v};
  };
  auto check = [&](const utils::RawFrame& f, const char* what) {
    SCOPED_TRACE(what);
    const Bytes jpeg = utils::jpegThumbnailFromPixels(f, 32);
    int w = 0, h = 0;
    const auto rgb = decodeRgb(jpeg, w, h);
    ASSERT_EQ(w, 32);
    ASSERT_EQ(h, 16);
    for (int x : {4, 27}) {  // well inside each half
      const auto want = color(x * 2);
      const uint8_t* px = &rgb[(8 * w + x) * 3];
      for (int c = 0; c < 3; ++c) EXPECT_NEAR(px[c], want[c], 24) << "x=" << x << " c=" << c;
    }
  };
  for (auto [fmt, bpp, name] :
       {std::tuple{utils::RawFrame::Format::RGB, 3, "RGB"}, std::tuple{utils::RawFrame::Format::RGBA, 4, "RGBA"},
        std::tuple{utils::RawFrame::Format::BGRA, 4, "BGRA"}, std::tuple{utils::RawFrame::Format::BGRX, 4, "BGRX"}}) {
    const int stride = W * bpp + 16;  // padded rows
    std::vector<uint8_t> px(static_cast<size_t>(stride) * H, 0xEE);
    const bool bgr = fmt == utils::RawFrame::Format::BGRA || fmt == utils::RawFrame::Format::BGRX;
    for (int y = 0; y < H; ++y)
      for (int x = 0; x < W; ++x) {
        auto c = color(x);
        uint8_t* p = &px[static_cast<size_t>(y) * stride + x * bpp];
        p[0] = uint8_t(bgr ? c[2] : c[0]);
        p[1] = uint8_t(c[1]);
        p[2] = uint8_t(bgr ? c[0] : c[2]);
        if (bpp == 4) p[3] = 255;
      }
    utils::RawFrame f;
    f.pixels = px.data();
    f.width = W;
    f.height = H;
    f.stride = stride;
    f.format = fmt;
    check(f, name);
    // bottom-up: the first row in memory is the bottom one
    f.pixels = px.data() + static_cast<size_t>(stride) * (H - 1);
    f.stride = -stride;
    check(f, name);
  }
  // NV12 and I420 with padded rows/height (like 1080 -> 1088), chroma located
  // implicitly and explicitly
  for (bool nv12 : {true, false}) {
    const int stride = W + 32, allocRows = H + 8;
    std::vector<uint8_t> buf(static_cast<size_t>(stride) * allocRows * 2, 0);
    uint8_t* yPlane = buf.data();
    uint8_t* uPlane = yPlane + static_cast<size_t>(stride) * allocRows;
    uint8_t* vPlane = uPlane + static_cast<size_t>(stride / 2) * (allocRows / 2);
    for (int y = 0; y < H; ++y)
      for (int x = 0; x < W; ++x) {
        const auto c = yuv(color(x));
        yPlane[y * stride + x] = uint8_t(c[0]);
        if (y % 2 == 0 && x % 2 == 0) {
          if (nv12) {
            uPlane[(y / 2) * stride + x] = uint8_t(c[1]);
            uPlane[(y / 2) * stride + x + 1] = uint8_t(c[2]);
          } else {
            uPlane[(y / 2) * (stride / 2) + x / 2] = uint8_t(c[1]);
            vPlane[(y / 2) * (stride / 2) + x / 2] = uint8_t(c[2]);
          }
        }
      }
    utils::RawFrame f;
    f.pixels = yPlane;
    f.width = W;
    f.height = H;
    f.stride = stride;
    f.format = nv12 ? utils::RawFrame::Format::NV12 : utils::RawFrame::Format::I420;
    f.u = uPlane;
    if (!nv12) f.v = vPlane;
    check(f, nv12 ? "NV12" : "I420");
  }
  utils::RawFrame empty;
  EXPECT_THROW((void)utils::jpegThumbnailFromPixels(empty, 32), WaError);
}

TEST(VideoThumbnail, CustomChainsAndFiles) {
  const Bytes video{1, 2, 3, 4, 5};
  // VideoFile: a temporary copy, or the caller's file as is
  std::string tempPath;
  {
    utils::VideoFile f(utils::VideoSource{video, ""});
    EXPECT_TRUE(f.temporary());
    tempPath = f.path();
    std::ifstream in(tempPath, std::ios::binary);
    EXPECT_EQ(Bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>()), video);
  }
  EXPECT_FALSE(std::filesystem::exists(tempPath));
  {
    utils::VideoFile f(utils::VideoSource{video, "/some/where/clip.mp4"});
    EXPECT_FALSE(f.temporary());
    EXPECT_EQ(f.path(), "/some/where/clip.mp4");
  }

  // a user thumbnailer sees the bytes, the source file and the width
  const auto file = std::filesystem::temp_directory_path() / "baileys-test-custom.mp4";
  std::ofstream(file, std::ios::binary).write(reinterpret_cast<const char*>(video.data()), video.size());
  std::string seenPath;
  Bytes seenData;
  int seenWidth = 0;
  const Bytes fakeJpeg{0xFF, 0xD8, 0xFF, 0xD9};
  auto custom = utils::makeVideoThumbnailer([&](const utils::VideoSource& v, int width) -> std::optional<Bytes> {
    seenPath = v.filePath;
    seenData = v.data;
    seenWidth = width;
    return fakeJpeg;
  });
  auto failing = utils::makeVideoThumbnailer(
      [](const utils::VideoSource&, int) -> std::optional<Bytes> { throw std::runtime_error("decoder crashed"); });
  auto none = utils::makeVideoThumbnailer([](const utils::VideoSource&, int) { return std::optional<Bytes>(); });

  utils::MediaMessageInput in;
  in.media = utils::MediaInput::fromFile(file.string());
  utils::MessageGenerationOptions opts = uploadOnly();
  opts.videoThumbnailer = utils::makeFallbackVideoThumbnailer({nullptr, failing, none, custom});
  const proto::Message m = utils::prepareWAMessageMedia(in, "video", opts);
  EXPECT_EQ(m.videomessage().jpegthumbnail(), std::string(fakeJpeg.begin(), fakeJpeg.end()));
  EXPECT_EQ(seenPath, file.string());
  EXPECT_EQ(seenData, video);
  EXPECT_EQ(seenWidth, 32);

  // a throwing thumbnailer alone: the video still goes out, without one
  opts.videoThumbnailer = failing;
  EXPECT_FALSE(utils::prepareWAMessageMedia(in, "video", opts).videomessage().has_jpegthumbnail());
  // a caller's jpegThumbnail wins
  seenWidth = 0;
  in.jpegThumbnail = Bytes{9, 9};
  opts.videoThumbnailer = custom;
  EXPECT_EQ(utils::prepareWAMessageMedia(in, "video", opts).videomessage().jpegthumbnail(), "\x09\x09");
  EXPECT_EQ(seenWidth, 0);
  std::filesystem::remove(file);

  EXPECT_TRUE(auth::Config{}.videoThumbnailer);                // on by default
#ifdef _WIN32
  EXPECT_TRUE(utils::makeMediaFoundationVideoThumbnailer());
#else
  EXPECT_FALSE(utils::makeMediaFoundationVideoThumbnailer());  // Windows only
#endif
}

TEST(Audio, DurationFromContainers) {
  // Ogg Opus: OpusHead (pre-skip 312) + a last page at 3 s
  auto oggPage = [](uint64_t granule, const Bytes& packet) {
    Bytes p{'O', 'g', 'g', 'S', 0, 0};
    for (int i = 0; i < 8; ++i) p.push_back(uint8_t(granule >> (8 * i)));
    p.insert(p.end(), 12, 0);  // serial, sequence, crc
    p.push_back(1);
    p.push_back(uint8_t(packet.size()));
    p.insert(p.end(), packet.begin(), packet.end());
    return p;
  };
  Bytes head{'O', 'p', 'u', 's', 'H', 'e', 'a', 'd', 1, 1, 0x38, 0x01, 0x80, 0xbb, 0, 0, 0, 0, 0};
  Bytes ogg = oggPage(0, head);
  const Bytes last = oggPage(48000 * 3 + 312, Bytes(10, 0));
  ogg.insert(ogg.end(), last.begin(), last.end());
  EXPECT_NEAR(*utils::getAudioDuration(ogg), 3.0, 1e-9);

  // WAV: 2 s at 16000 bytes/s
  Bytes wav{'R', 'I', 'F',  'F',  0, 0, 0,    0,    'W', 'A', 'V', 'E', 'f', 'm', 't', ' ', 16,  0,   0,    0,    1, 0,
            1,   0,   0x40, 0x1f, 0, 0, 0x80, 0x3e, 0,   0,   2,   0,   16,  0,   'd', 'a', 't', 'a', 0x00, 0x7d, 0, 0};
  wav.resize(wav.size() + 32000);
  EXPECT_NEAR(*utils::getAudioDuration(wav), 2.0, 1e-9);

  // MP4: ftyp + moov/mvhd (timescale 1000, duration 4500)
  Bytes mp4{0, 0, 0, 16, 'f', 't', 'y', 'p', 'M', '4', 'A', ' ', 0, 0, 0, 0};
  Bytes mvhd(8 + 100, 0);
  mvhd[3] = uint8_t(mvhd.size());
  std::memcpy(&mvhd[4], "mvhd", 4);
  mvhd[8 + 12 + 2] = 0x03;  // timescale 1000 = 0x3e8
  mvhd[8 + 12 + 3] = 0xe8;
  mvhd[8 + 16 + 2] = 0x11;  // duration 4500 = 0x1194
  mvhd[8 + 16 + 3] = 0x94;
  Bytes moov{0, 0, 0, uint8_t(8 + mvhd.size()), 'm', 'o', 'o', 'v'};
  moov.insert(moov.end(), mvhd.begin(), mvhd.end());
  mp4.insert(mp4.end(), moov.begin(), moov.end());
  EXPECT_NEAR(*utils::getAudioDuration(mp4), 4.5, 1e-9);

  // MP3: 10 MPEG-1 layer III frames, 128 kbps, 44.1 kHz (417 bytes each, no Xing)
  Bytes mp3;
  for (int i = 0; i < 10; ++i) {
    Bytes frame(417, 0);
    frame[0] = 0xff;
    frame[1] = 0xfb;
    frame[2] = 0x90;
    frame[3] = 0x44;
    mp3.insert(mp3.end(), frame.begin(), frame.end());
  }
  EXPECT_NEAR(*utils::getAudioDuration(mp3), 10 * 1152.0 / 44100, 1e-9);
  EXPECT_FALSE(utils::getAudioDuration(Bytes(100, 7)));
}

// ---------------------------------------------------------------- link previews

#include "utils/link_preview.h"

TEST(LinkPreview, ParsesLikeLinkPreviewJs) {
  // expectations from link-preview-js 5.0.0 getPreviewFromContent on the same pages
  struct Case {
    std::string url, html, title;
    std::optional<std::string> description;
    std::vector<std::string> images;
  };
  const std::vector<Case> cases = {
      {"https://a.example/x/page.html",
       R"(<html><head><title>Plain &amp; simple</title><meta name="description" content="Desc &quot;q&quot;"></head><body><img src="img/1.png"><img src="/abs.png"><img src="img/1.png"></body></html>)",
       "Plain & simple",
       "Desc \"q\"",
       {"https://a.example/x/img/1.png", "https://a.example/abs.png"}},
      {"https://b.example/",
       R"(<html><head><meta property="og:title" content="OG Title"><meta property="og:description" content="OG desc"><meta property="og:image" content="//cdn.example/i.jpg"><meta property="og:image" content="https://cdn.example/2.jpg"><title>ignored</title></head></html>)",
       "OG Title",
       "OG desc",
       {"https://cdn.example/i.jpg", "https://cdn.example/2.jpg"}},
      {"https://c.example/dir/",
       R"(<head><TITLE>Upper</TITLE><META NAME="Description" CONTENT='single &#8212; quoted'><link rel="image_src" href="thumb.jpg"></head><img src="x.png">)",
       "Upper",
       "single — quoted",
       {"https://c.example/dir/thumb.jpg"}},
      {"https://d.example/",
       R"(<head><meta name="og:title" content="Name title"><meta name="og:image" content="/n.jpg"><!-- <meta property="og:image" content="/hidden.jpg"> --><script>var s = "<meta property='og:image' content='/js.jpg'>"</script></head>)",
       "Name title",
       std::nullopt,
       {"https://d.example/n.jpg"}},
  };
  for (const auto& c : cases) {
    const utils::LinkPreviewInfo info = utils::parseLinkPreviewHtml(c.html, c.url);
    EXPECT_EQ(info.title, c.title) << c.url;
    EXPECT_EQ(info.description, c.description) << c.url;
    EXPECT_EQ(info.images, c.images) << c.url;
  }
  EXPECT_TRUE(utils::isValidPreviewUrl("https://example.com/a"));
  EXPECT_FALSE(utils::isValidPreviewUrl("https://127.0.0.1/"));
  EXPECT_FALSE(utils::isValidPreviewUrl("https://192.168.1.10/"));
  EXPECT_FALSE(utils::isValidPreviewUrl("https://printer.local/"));
  EXPECT_FALSE(utils::isValidPreviewUrl("https://10.0.0.1.nip.io/"));
  EXPECT_FALSE(utils::isValidPreviewUrl("https://localhost/"));
  EXPECT_TRUE(utils::isValidPreviewUrl("http://8.8.8.8/x"));
  EXPECT_TRUE(utils::isValidPreviewUrl("https://127.0.0.1:8080/", true));
  EXPECT_EQ(utils::resolveUrl("../y.png", "https://h.example/a/b"), "https://h.example/y.png");
  EXPECT_EQ(utils::resolveUrl("./c/../d/", "https://h.example/a/b"), "https://h.example/a/d/");
  EXPECT_EQ(utils::resolveUrl("https://x.example", "https://h.example/a"), "https://x.example");
  EXPECT_EQ(utils::resolveUrl("?q=1", "https://h.example/a/b?x"), "https://h.example/a/b?q=1");
}

TEST(MessageContent, ProductCardUploadsItsImage) {
  utils::AnyMessageContent c;
  utils::ProductContent p;
  p.product.set_productid("P1");
  p.product.set_title("Mug");
  p.product.set_currencycode("EUR");
  p.product.set_priceamount1000(9990);
  p.productImage = utils::MediaInput::fromBytes(makeBmp(64, 64));
  p.businessOwnerJid = "15550000009@s.whatsapp.net";
  p.body = "Buy now";
  c.product = p;
  utils::MessageGenerationOptions opts;
  std::string uploadedType;
  opts.upload = [&](const Bytes&, const utils::MediaType& type, const std::string&) {
    uploadedType = type;
    utils::MediaUploadResult r;
    r.directPath = "/v/t62/product";
    r.mediaUrl = "https://mmg.whatsapp.net/v/t62/product";
    return r;
  };
  const proto::Message m = utils::generateWAMessageContent(c, opts);
  ASSERT_TRUE(m.has_productmessage());
  EXPECT_EQ(uploadedType, "image");
  const auto& pm = m.productmessage();
  EXPECT_EQ(pm.product().title(), "Mug");
  EXPECT_EQ(pm.product().priceamount1000(), 9990);
  EXPECT_EQ(pm.product().productimage().directpath(), "/v/t62/product");
  EXPECT_EQ(pm.product().productimage().width(), 64u);
  EXPECT_TRUE(pm.product().productimage().has_jpegthumbnail());
  EXPECT_EQ(pm.businessownerjid(), "15550000009@s.whatsapp.net");
  EXPECT_EQ(pm.body(), "Buy now");
  EXPECT_FALSE(pm.has_footer());
  EXPECT_EQ(utils::getMessageType(m), "media");  // getMediaType: "product"
  EXPECT_EQ(utils::getMediaType(m), "product");
}

// ---------------------------------------------------------------- voice-note waveforms

#ifdef BAILEYS_HAS_OPUS
#include <opus.h>
#endif
#include <cmath>

namespace {
// A 1 s tone whose loudness ramps up 0 -> 1 (48 kHz mono).
std::vector<float> rampTone() {
  std::vector<float> s(48000);
  for (size_t i = 0; i < s.size(); ++i)
    s[i] = float(double(i) / s.size() * std::sin(2 * M_PI * 440 * double(i) / 48000));
  return s;
}
}  // namespace

TEST(Audio, WaveformFromWav) {
  const auto tone = rampTone();
  Bytes wav{'R', 'I', 'F',  'F',  0, 0, 0, 0,    'W', 'A', 'V', 'E', 'f', 'm', 't', ' ', 16,  0,   0, 0, 1, 0,
            1,   0,   0x80, 0xbb, 0, 0, 0, 0x77, 1,   0,   2,   0,   16,  0,   'd', 'a', 't', 'a', 0, 0, 0, 0};
  const uint32_t dataSize = uint32_t(tone.size() * 2);
  for (int i = 0; i < 4; ++i) wav[40 + i] = uint8_t(dataSize >> (8 * i));
  for (float v : tone) {
    const int16_t x = int16_t(std::lround(v * 32767));
    wav.push_back(uint8_t(x & 0xff));
    wav.push_back(uint8_t((x >> 8) & 0xff));
  }
  const auto w = utils::getAudioWaveform(wav);
  ASSERT_TRUE(w);
  ASSERT_EQ(w->size(), 64u);
  EXPECT_EQ(w->back(), 100);                                                   // the loudest block scales to 100
  EXPECT_LE((*w)[0], 2);                                                       // silence at the start
  EXPECT_NEAR((*w)[31], 49, 3);                                                // halfway: about half as loud
  for (size_t i = 1; i < w->size(); ++i) EXPECT_GE((*w)[i] + 1, (*w)[i - 1]);  // rising
  EXPECT_NEAR(*utils::getAudioDuration(wav), 1.0, 1e-9);
  EXPECT_FALSE(utils::getAudioWaveform(Bytes(64, 1)));
}

#ifdef BAILEYS_HAS_OPUS
TEST(Audio, WaveformFromOggOpusVoiceNote) {
  int err = 0;
  OpusEncoder* enc = opus_encoder_create(48000, 1, OPUS_APPLICATION_VOIP, &err);
  ASSERT_EQ(err, OPUS_OK);
  const auto tone = rampTone();
  auto page = [](uint64_t granule, int seq, uint8_t flags, const std::vector<Bytes>& packets) {
    Bytes p{'O', 'g', 'g', 'S', 0, flags};
    for (int i = 0; i < 8; ++i) p.push_back(uint8_t(granule >> (8 * i)));
    for (int i = 0; i < 4; ++i) p.push_back(i == 0 ? 7 : 0);  // serial
    for (int i = 0; i < 4; ++i) p.push_back(uint8_t(seq >> (8 * i)));
    p.insert(p.end(), 4, 0);  // CRC (not checked)
    Bytes lacing;
    for (const auto& pk : packets) {
      size_t n = pk.size();
      while (n >= 255) {
        lacing.push_back(255);
        n -= 255;
      }
      lacing.push_back(uint8_t(n));
    }
    p.push_back(uint8_t(lacing.size()));
    p.insert(p.end(), lacing.begin(), lacing.end());
    for (const auto& pk : packets) p.insert(p.end(), pk.begin(), pk.end());
    return p;
  };
  Bytes head{'O', 'p', 'u', 's', 'H', 'e', 'a', 'd', 1, 1, 0x38, 0x01, 0x80, 0xbb, 0, 0, 0, 0, 0};
  Bytes tags{'O', 'p', 'u', 's', 'T', 'a', 'g', 's', 4, 0, 0, 0, 't', 'e', 's', 't', 0, 0, 0, 0};
  Bytes ogg = page(0, 0, 2, {head});
  const Bytes t = page(0, 1, 0, {tags});
  ogg.insert(ogg.end(), t.begin(), t.end());
  std::vector<Bytes> packets;
  for (size_t off = 0; off + 960 <= tone.size(); off += 960) {  // 20 ms frames
    Bytes pk(4000);
    const int n = opus_encode_float(enc, tone.data() + off, 960, pk.data(), int(pk.size()));
    ASSERT_GT(n, 0);
    pk.resize(size_t(n));
    packets.push_back(pk);
  }
  opus_encoder_destroy(enc);
  const Bytes audio = page(312 + tone.size(), 2, 4, packets);
  ogg.insert(ogg.end(), audio.begin(), audio.end());

  EXPECT_NEAR(*utils::getAudioDuration(ogg), 1.0, 1e-9);
  const auto w = utils::getAudioWaveform(ogg);
  ASSERT_TRUE(w);
  ASSERT_EQ(w->size(), 64u);
  EXPECT_GE(*std::max_element(w->begin() + 48, w->end()), 95);  // loud at the end
  EXPECT_LE((*w)[1], 10);                                       // quiet at the start
  EXPECT_LT((*w)[16], (*w)[48]);

  // a voice note gets its waveform (and duration) when sent
  utils::MediaMessageInput ptt;
  ptt.media = utils::MediaInput::fromBytes(ogg);
  ptt.ptt = true;
  utils::MessageGenerationOptions opts;
  opts.upload = [](const Bytes&, const utils::MediaType&, const std::string&) {
    return utils::MediaUploadResult{"https://mmg.whatsapp.net/v/x", "/v/x", "", 0, ""};
  };
  const proto::Message m = utils::prepareWAMessageMedia(ptt, "audio", opts);
  EXPECT_EQ(m.audiomessage().waveform(), std::string(w->begin(), w->end()));
  EXPECT_EQ(m.audiomessage().seconds(), 1u);
}
#endif
