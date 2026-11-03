// Fuzz target: STUN for the WhatsApp relay (src/voip/stun): type, attribute
// walk, error code, allocate/pong checks, classify, binding success.
// Invariants beyond no crash/UB: attributes lie inside the packet; a binding
// success answer is a STUN binding success for the request's transaction.
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

#include "voip/stun.h"

using namespace wa;
using namespace wa::voip;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const std::span<const uint8_t> in(data, size);
  (void)classify(in);
  (void)stunType(in);
  (void)stunErrorCode(in);
  (void)isAllocateOrBindingSuccess(in);
  (void)isAllocateError(in);
  StunTransactionId tx{};
  if (size >= 20) std::copy_n(data + 8, 12, tx.begin());
  (void)isPong(in, tx);
  for (const auto& a : stunAttributes(in))
    if (a.value.data() < data || a.value.data() + a.value.size() > data + size) std::abort();
  static const Bytes key{'k', 'e', 'y'};
  if (auto reply = bindingSuccessFor(in, key)) {
    if (stunType(*reply) != kStunBindingSuccess || reply->size() < 20 ||
        !std::equal(tx.begin(), tx.end(), reply->begin() + 8))
      std::abort();
  }
  return 0;
}
