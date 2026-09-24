#pragma once
#include <string>

// Minimal leveled logger (Baileys' pino `logger`). Messages go to stderr; the
// level comes from setLogLevel() or the WA_LOG_LEVEL environment variable
// (trace|debug|info|warn|error|silent, default "warn").
namespace wa::log {

enum class Level { Trace = 0, Debug, Info, Warn, Error, Silent };

void setLevel(Level level);
Level level();
bool enabled(Level level);
void write(Level level, const std::string& msg);

inline void trace(const std::string& m) { if (enabled(Level::Trace)) write(Level::Trace, m); }
inline void debug(const std::string& m) { if (enabled(Level::Debug)) write(Level::Debug, m); }
inline void info(const std::string& m) { if (enabled(Level::Info)) write(Level::Info, m); }
inline void warn(const std::string& m) { if (enabled(Level::Warn)) write(Level::Warn, m); }
inline void error(const std::string& m) { if (enabled(Level::Error)) write(Level::Error, m); }

}  // namespace wa::log
