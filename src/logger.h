#pragma once
#include <functional>
#include <string>

// Minimal leveled logger (Baileys' pino `logger`). Messages go to stderr, or
// to the sink set with setSink (Baileys' custom `logger` option); the level
// comes from setLevel() or the WA_LOG_LEVEL environment variable
// (trace|debug|info|warn|error|silent, default "warn").
namespace wa::log {

enum class Level { Trace = 0, Debug, Info, Warn, Error, Silent };

void setLevel(Level level) noexcept;
[[nodiscard]] Level level() noexcept;
[[nodiscard]] bool enabled(Level level) noexcept;
void write(Level level, const std::string& msg);
// Receives every enabled message instead of stderr (from any thread; calls
// are serialized). An empty function restores stderr.
using Sink = std::function<void(Level level, const std::string& msg)>;
void setSink(Sink sink);

// While alive, messages written on this thread go to `sink` instead (when it
// is set): the per-socket Config::logger, installed on the socket's threads.
class ThreadSinkScope {
 public:
  explicit ThreadSinkScope(const Sink* sink) noexcept;
  ~ThreadSinkScope();
  ThreadSinkScope(const ThreadSinkScope&) = delete;
  ThreadSinkScope& operator=(const ThreadSinkScope&) = delete;

 private:
  const Sink* prev_;
};

inline void trace(const std::string& m) {
  if (enabled(Level::Trace)) write(Level::Trace, m);
}
inline void debug(const std::string& m) {
  if (enabled(Level::Debug)) write(Level::Debug, m);
}
inline void info(const std::string& m) {
  if (enabled(Level::Info)) write(Level::Info, m);
}
inline void warn(const std::string& m) {
  if (enabled(Level::Warn)) write(Level::Warn, m);
}
inline void error(const std::string& m) {
  if (enabled(Level::Error)) write(Level::Error, m);
}

}  // namespace wa::log
