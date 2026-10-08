#pragma once
// The handful of socket calls whose spelling differs between POSIX and
// Winsock, in one place, so net.cpp / ws_client.cpp / http.cpp read the same
// on both. POSIX behaviour is exactly what those files did before.
//
// Windows (the WP8.1 port, NT 6.3):
//   - a socket stays an int, as the rest of the library holds it: Winsock's
//     SOCKET is a UINT_PTR, but its values are small handles, and
//     INVALID_SOCKET converts to -1;
//   - poll() is select(), not WSAPoll: on NT 6.3 WSAPoll never reports a failed
//     non-blocking connect (fixed in Windows 10 2004), so a refused connect
//     would wait out its whole deadline. select() reports it in exceptfds,
//     which poll() returns as kError;
//   - the wake pair (ws_client: send() and close() waking the I/O thread) is a
//     connected loopback TCP pair: select() only waits on sockets, so pipe()
//     cannot be one;
//   - Winsock is started once, on first use (startup()), never by the caller.
#include <cstddef>
#include <cstdint>
#include <string>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

namespace wa::net::sock {

using Fd = int;

constexpr short kReadable = 1, kWritable = 2, kError = 4;

struct PollFd {
  Fd fd;
  short events;   // kReadable | kWritable
  short revents;  // what is ready; kError: an error or a hang-up the next call reports
};

void startup();
[[nodiscard]] int lastError() noexcept;
[[nodiscard]] bool interrupted(int err) noexcept;
[[nodiscard]] bool wouldBlock(int err) noexcept;
[[nodiscard]] bool connectPending(int err) noexcept;
[[nodiscard]] std::string errorText(int err);

// Non-blocking, close-on-exec, never raising SIGPIPE. -1 on failure (lastError()).
[[nodiscard]] Fd open(int family, int type, int protocol) noexcept;
void close(Fd fd) noexcept;
[[nodiscard]] long recv(Fd fd, void* buf, size_t len) noexcept;
[[nodiscard]] long send(Fd fd, const void* buf, size_t len) noexcept;
[[nodiscard]] int socketError(Fd fd) noexcept;  // SO_ERROR
void setNoDelay(Fd fd) noexcept;

// > 0: entries ready; 0: timed out; < 0: failed (lastError()). timeoutMs < 0: forever.
[[nodiscard]] int poll(PollFd* fds, int n, int timeoutMs) noexcept;

// A non-blocking listener on 127.0.0.1, any port (written to `port`).
[[nodiscard]] Fd listenLoopback(uint16_t& port) noexcept;
[[nodiscard]] Fd accept(Fd listener) noexcept;  // non-blocking; -1 when none is waiting

// The wake pair: readEnd becomes readable after wakeSignal(writeEnd) until
// wakeDrain(readEnd). Signalling an already signalled pair is harmless.
[[nodiscard]] bool wakePair(Fd& readEnd, Fd& writeEnd) noexcept;
void wakeSignal(Fd writeEnd) noexcept;
void wakeDrain(Fd readEnd) noexcept;

}  // namespace wa::net::sock
