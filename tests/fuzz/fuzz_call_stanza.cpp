// Fuzz target: call stanzas from the wire (src/voip/stanza) through the existing
// WABinary decoder: relay allocation and endpoint choice, voip_settings,
// capability bits, ended-offer / video checks, typed acks, latency values.
// Invariants beyond no crash/UB: a chosen endpoint is one of the relay's.
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <string>

#include "binary/binary.h"
#include "binary/node_utils.h"
#include "voip/stanza.h"

using namespace wa;
using namespace wa::voip;

namespace {

void walk(const binary::BinaryNode& n, int depth) {
  if (depth > 8) return;
  (void)decodeLatency(binary::attrOr(n, "latency"));
  (void)peerCapabilityBit(n, kCapabilityIndexMlow);
  (void)offerHasVideo(n);
  (void)isEndedOffer(n);
  (void)buildTypedCallAck(n, "video");
  if (const auto* b = std::get_if<Bytes>(&n.content)) {
    (void)parseVoipSettings(std::string(b->begin(), b->end()));
    (void)capabilityBit(1, *b, kCapabilityIndexMlow);
  }
  for (const auto& c : binary::getAllChildren(n)) walk(c, depth + 1);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  binary::BinaryNode node;
  try {
    node = binary::decodeBinaryNode(Bytes(data, data + size));
  } catch (const std::exception&) {
    return 0;
  }
  walk(node, 0);
  if (auto relay = findRelay(node))
    for (bool inbound : {false, true})
      if (const RelayEndpoint* ep = chooseEndpoint(*relay, inbound))
        if (ep < relay->endpoints.data() || ep >= relay->endpoints.data() + relay->endpoints.size()) std::abort();
  return 0;
}
