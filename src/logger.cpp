#include "logger.h"

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>

namespace wa::log {
namespace {
Level fromEnv() {
  const char* v = std::getenv("WA_LOG_LEVEL");
  if (!v) return Level::Warn;
  const char* names[] = {"trace", "debug", "info", "warn", "error", "silent"};
  for (int i = 0; i < 6; i++)
    if (std::strcmp(v, names[i]) == 0) return static_cast<Level>(i);
  return Level::Warn;
}
std::atomic<int> gLevel{static_cast<int>(fromEnv())};
std::mutex gMtx;
Sink gSink;  // guarded by gMtx
}  // namespace

void setSink(Sink sink) {
  std::lock_guard<std::mutex> lk(gMtx);
  gSink = std::move(sink);
}

void setLevel(Level l) { gLevel = static_cast<int>(l); }
Level level() { return static_cast<Level>(gLevel.load()); }
bool enabled(Level l) { return static_cast<int>(l) >= gLevel.load() && l != Level::Silent; }

void write(Level l, const std::string& msg) {
  static const char* tags[] = {"TRACE", "DEBUG", "INFO", "WARN", "ERROR", ""};
  std::lock_guard<std::mutex> lk(gMtx);
  if (gSink) {
    gSink(l, msg);
    return;
  }
  std::fprintf(stderr, "baileys-cpp %s: %s\n", tags[static_cast<int>(l)], msg.c_str());
}

}  // namespace wa::log
