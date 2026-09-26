#include "utils/generics.h"

#include <chrono>
#include <map>
#include <stdexcept>

#include "binary/node_utils.h"
#include "crypto/cipher.h"

namespace wa::utils {

Bytes writeRandomPadMax16(const Bytes& msg) {
  const uint8_t padLength = (crypto::randomBytes(1)[0] & 0x0f) + 1;
  Bytes out = msg;
  out.insert(out.end(), padLength, padLength);
  return out;
}

Bytes unpadRandomMax16(const Bytes& padded) {
  if (padded.empty()) throw std::runtime_error("unpadPkcs7 given empty bytes");
  const uint8_t r = padded.back();
  if (r > padded.size())
    throw std::runtime_error("unpad given " + std::to_string(padded.size()) + " bytes, but pad is " +
                             std::to_string(r));
  return Bytes(padded.begin(), padded.end() - r);
}

Bytes encodeWAMessage(const proto::Message& message) {
  const std::string s = message.SerializeAsString();
  return writeRandomPadMax16(Bytes(s.begin(), s.end()));
}

std::string getKeyAuthor(const WAMessageKey& key, const std::string& meId) {
  if (key.fromMe) return meId;
  for (const std::string* s : {&key.participantAlt, &key.remoteJidAlt, &key.participant, &key.remoteJid})
    if (!s->empty()) return *s;
  return "";
}

int64_t unixTimestampMs() {
  using namespace std::chrono;
  return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

int64_t unixTimestampSeconds() { return unixTimestampMs() / 1000; }

std::optional<proto::WebMessageInfo_Status> getStatusFromReceiptType(const std::optional<std::string>& type) {
  if (!type) return proto::WebMessageInfo_Status_DELIVERY_ACK;
  if (*type == "sender") return proto::WebMessageInfo_Status_SERVER_ACK;
  if (*type == "played") return proto::WebMessageInfo_Status_PLAYED;
  if (*type == "read" || *type == "read-self") return proto::WebMessageInfo_Status_READ;
  return std::nullopt;
}

std::string getCallStatusFromNode(const binary::BinaryNode& n) {
  const std::string& tag = n.tag;
  if (tag == "offer" || tag == "offer_notice") return "offer";
  if (tag == "terminate") return binary::attrOr(n, "reason") == "timeout" ? "timeout" : "terminate";
  if (tag == "preaccept" || tag == "transport" || tag == "relaylatency" || tag == "reject" || tag == "accept")
    return tag;
  return "ringing";
}

namespace {
// messages.ts getFutureProofMessage: the wrapped FutureProofMessage, if any.
const proto::Message_FutureProofMessage* futureProof(const proto::Message& m) {
  if (m.has_ephemeralmessage()) return &m.ephemeralmessage();
  if (m.has_viewoncemessage()) return &m.viewoncemessage();
  if (m.has_documentwithcaptionmessage()) return &m.documentwithcaptionmessage();
  if (m.has_viewoncemessagev2()) return &m.viewoncemessagev2();
  if (m.has_viewoncemessagev2extension()) return &m.viewoncemessagev2extension();
  if (m.has_editedmessage()) return &m.editedmessage();
  if (m.has_associatedchildmessage()) return &m.associatedchildmessage();
  if (m.has_groupstatusmessage()) return &m.groupstatusmessage();
  if (m.has_groupstatusmessagev2()) return &m.groupstatusmessagev2();
  return nullptr;
}
}  // namespace

const proto::Message* normalizeMessageContent(const proto::Message* content) {
  if (!content) return nullptr;
  for (int i = 0; i < 5; i++) {
    const proto::Message_FutureProofMessage* inner = futureProof(*content);
    if (!inner) break;
    content = &inner->message();
  }
  return content;
}

std::string getContentType(const proto::Message* content) {
  if (!content) return "";
  std::vector<const google::protobuf::FieldDescriptor*> fields;
  content->GetReflection()->ListFields(*content, &fields);
  for (const auto* f : fields) {
    const std::string k(f->json_name());  // string_view in protobuf >= 22
    if ((k == "conversation" || k.find("Message") != std::string::npos) && k != "senderKeyDistributionMessage")
      return k;
  }
  return "";
}

std::vector<KeysByChat> aggregateMessageKeysNotFromMe(const std::vector<WAMessageKey>& keys) {
  std::vector<KeysByChat> out;
  std::map<std::string, size_t> index;
  for (const WAMessageKey& k : keys) {
    if (k.fromMe) continue;
    const std::string uq = k.remoteJid + ":" + k.participant;
    auto [it, fresh] = index.emplace(uq, out.size());
    if (fresh) out.push_back({k.remoteJid, k.participant, {}});
    out[it->second].messageIds.push_back(k.id);
  }
  return out;
}

const proto::Message_HistorySyncNotification* getHistoryMsg(const proto::Message* message) {
  const proto::Message* c = normalizeMessageContent(message);
  if (!c || !c->has_protocolmessage() || !c->protocolmessage().has_historysyncnotification()) return nullptr;
  return &c->protocolmessage().historysyncnotification();
}

}  // namespace wa::utils
