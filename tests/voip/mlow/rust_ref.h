#pragma once
// whatsapp-rust's MLow codec as a subprocess (tests/voip/mlow_ref), the
// reference for differential tests. Only with BAILEYS_MLOW_RUST_REFERENCE=ON.
#include <sys/types.h>

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace wa::voip::mlow::test {

class RustRef {
 public:
  struct Decoded {
    std::vector<float> pcm;
    std::array<uint8_t, 4> report;  // decoded, concealed, offPoint, inactiveOrSid
    bool panicked = false;          // the Rust decoder panicked; it was replaced by a fresh one
  };

  // nullopt when the harness was not built.
  static std::optional<RustRef> start();
  RustRef(RustRef&& o) noexcept;
  RustRef(const RustRef&) = delete;
  RustRef& operator=(const RustRef&) = delete;
  RustRef& operator=(RustRef&&) = delete;
  ~RustRef();

  std::string version();
  void reset();
  // One packet per 960-sample frame; nullopt where the encoder reported an error.
  std::vector<std::optional<std::vector<uint8_t>>> encode(std::span<const float> pcm);
  std::vector<std::optional<std::vector<uint8_t>>> encode(std::span<const int16_t> pcm);
  std::vector<Decoded> decode(int redundancy, const std::vector<std::vector<uint8_t>>& payloads);
  // Rust's own timing over these frames (fresh codec each rep): {encode, decode} ns per frame.
  std::pair<uint64_t, uint64_t> bench(int reps, std::span<const int16_t> pcm);

 private:
  RustRef(pid_t pid, int in, int out) : pid_(pid), in_(in), out_(out) {}
  void write(const void* p, size_t n);
  void read(void* p, size_t n);
  std::string line();
  std::vector<std::optional<std::vector<uint8_t>>> readPackets(size_t n);

  pid_t pid_;
  int in_, out_;  // its stdin, its stdout
};

}  // namespace wa::voip::mlow::test
