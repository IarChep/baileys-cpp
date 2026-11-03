#include "rust_ref.h"

#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

#include <cstring>
#include <filesystem>
#include <stdexcept>
#include <thread>
#include <utility>

namespace wa::voip::mlow::test {

constexpr size_t kFrame = 960;

std::optional<RustRef> RustRef::start() {
#ifndef WA_MLOW_REF_BIN
  return std::nullopt;
#else
  if (!std::filesystem::exists(WA_MLOW_REF_BIN)) return std::nullopt;
  signal(SIGPIPE, SIG_IGN);
  int toChild[2], fromChild[2];
  if (pipe(toChild) != 0 || pipe(fromChild) != 0) throw std::runtime_error("pipe");
  const pid_t pid = fork();
  if (pid < 0) throw std::runtime_error("fork");
  if (pid == 0) {
    dup2(toChild[0], 0);
    dup2(fromChild[1], 1);
    for (const int fd : {toChild[0], toChild[1], fromChild[0], fromChild[1]}) close(fd);
    execl(WA_MLOW_REF_BIN, WA_MLOW_REF_BIN, static_cast<char*>(nullptr));
    _exit(127);
  }
  close(toChild[0]);
  close(fromChild[1]);
  return RustRef(pid, toChild[1], fromChild[0]);
#endif
}

RustRef::RustRef(RustRef&& o) noexcept
    : pid_(std::exchange(o.pid_, -1)), in_(std::exchange(o.in_, -1)), out_(std::exchange(o.out_, -1)) {}

RustRef::~RustRef() {
  if (pid_ < 0) return;
  close(in_);
  close(out_);
  waitpid(pid_, nullptr, 0);
}

void RustRef::write(const void* p, size_t n) {
  const auto* b = static_cast<const uint8_t*>(p);
  while (n > 0) {
    const ssize_t w = ::write(in_, b, n);
    if (w <= 0) throw std::runtime_error("mlow_ref: write failed");
    b += w;
    n -= static_cast<size_t>(w);
  }
}

void RustRef::read(void* p, size_t n) {
  auto* b = static_cast<uint8_t*>(p);
  while (n > 0) {
    const ssize_t r = ::read(out_, b, n);
    if (r <= 0) throw std::runtime_error("mlow_ref: read failed");
    b += r;
    n -= static_cast<size_t>(r);
  }
}

std::string RustRef::line() {
  std::string s;
  for (char c = 0; read(&c, 1), c != '\n';) s.push_back(c);
  return s;
}

std::string RustRef::version() {
  write("version\n", 8);
  return line();
}

void RustRef::reset() {
  write("reset\n", 6);
  line();
}

std::vector<std::optional<std::vector<uint8_t>>> RustRef::readPackets(size_t n) {
  std::vector<std::optional<std::vector<uint8_t>>> out;
  for (size_t i = 0; i < n; ++i) {
    uint32_t len = 0;
    read(&len, 4);
    if (len == 0xffffffffu) {
      out.emplace_back(std::nullopt);
      continue;
    }
    std::vector<uint8_t> p(len);
    read(p.data(), len);
    out.emplace_back(std::move(p));
  }
  return out;
}

// The harness answers frame by frame, so the pipe could fill both ways: the
// writer runs on its own thread.
std::vector<std::optional<std::vector<uint8_t>>> RustRef::encode(std::span<const float> pcm) {
  const size_t n = pcm.size() / kFrame;
  const std::string cmd = "encode-f32 " + std::to_string(n) + "\n";
  write(cmd.data(), cmd.size());
  std::thread w([&] { write(pcm.data(), n * kFrame * sizeof(float)); });
  auto out = readPackets(n);
  w.join();
  return out;
}

std::vector<std::optional<std::vector<uint8_t>>> RustRef::encode(std::span<const int16_t> pcm) {
  const size_t n = pcm.size() / kFrame;
  const std::string cmd = "encode-i16 " + std::to_string(n) + "\n";
  write(cmd.data(), cmd.size());
  std::thread w([&] { write(pcm.data(), n * kFrame * sizeof(int16_t)); });
  auto out = readPackets(n);
  w.join();
  return out;
}

std::vector<RustRef::Decoded> RustRef::decode(int redundancy, const std::vector<std::vector<uint8_t>>& payloads) {
  const std::string cmd = "decode " + std::to_string(redundancy) + " " + std::to_string(payloads.size()) + "\n";
  write(cmd.data(), cmd.size());
  std::thread w([&] {
    for (const auto& p : payloads) {
      const auto len = static_cast<uint32_t>(p.size());
      write(&len, 4);
      write(p.data(), p.size());
    }
  });
  std::vector<Decoded> out;
  for (size_t i = 0; i < payloads.size(); ++i) {
    uint32_t samples = 0;
    read(&samples, 4);
    Decoded d;
    if (samples == 0xfffffffeu) {
      d.panicked = true;
      out.push_back(std::move(d));
      continue;
    }
    d.pcm.resize(samples);
    read(d.pcm.data(), samples * sizeof(float));
    read(d.report.data(), 4);
    out.push_back(std::move(d));
  }
  w.join();
  return out;
}

std::pair<uint64_t, uint64_t> RustRef::bench(int reps, std::span<const int16_t> pcm) {
  const size_t n = pcm.size() / kFrame;
  const std::string cmd = "bench " + std::to_string(reps) + " " + std::to_string(n) + "\n";
  write(cmd.data(), cmd.size());
  write(pcm.data(), n * kFrame * sizeof(int16_t));
  const std::string l = line();
  const size_t sp = l.find(' ');
  return {std::stoull(l.substr(0, sp)), std::stoull(l.substr(sp + 1))};
}

}  // namespace wa::voip::mlow::test
