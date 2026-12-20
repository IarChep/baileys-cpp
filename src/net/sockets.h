#pragma once
// The socket backend: every OS call the library makes for networking - name
// resolution, TCP and UDP sockets, readiness waits, the wake pair - goes through these
// functions, and nothing else in the library includes a platform socket header.
//
// A backend is one .cpp file that defines all of them. CMake's
// BAILEYS_NET_BACKEND picks it (default: by platform):
//   posix   sockets_posix.cpp  - BSD sockets + poll() (Linux, Android, macOS, BSD)
//   win32   sockets_win32.cpp  - Winsock 2 + select() (Windows NT 6.3+, WP8.1 too)
//   <path>  your own .cpp, compiled into baileys-cpp in place of those: it can
//           include "net/sockets.h" and "net/net.h" (for NetError)
// tests/test_sockets.cpp is what a backend has to pass.
//
// The contract, for every backend:
//   - a socket is an Fd, a small int; -1 is "none" (the rest of the library and
//     its users hold sockets as int, see net::Stream::fd());
//   - every socket the library gets from open(), openUdp() or wakePair() is non-blocking
//     and not inherited by child processes, and send() on it never raises a
//     signal (SIGPIPE) when the peer is gone;
//   - error codes are the backend's own (errno, WSAGetLastError(), ...): the
//     library only passes them to the predicates below and to errorText();
//   - all functions are thread-safe in the sense the OS calls are: the library
//     never uses one socket from two threads at once, except wakeSignal().
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace wa::net::sock {

using Fd = int;

// ------------------------------------------------------------------ setup

// One-time global initialisation (Winsock's WSAStartup); idempotent and
// thread-safe. Every other function calls it itself when it needs it, so the
// library's users never have to.
void startup();

// ------------------------------------------------------------------ errors

// The error of the last failed call on this thread.
[[nodiscard]] int lastError() noexcept;
[[nodiscard]] bool interrupted(int err) noexcept;     // retry the call (EINTR)
[[nodiscard]] bool wouldBlock(int err) noexcept;      // recv/send: wait for readiness (EAGAIN)
[[nodiscard]] bool connectPending(int err) noexcept;  // connect: wait writable, then socketError() (EINPROGRESS)
[[nodiscard]] std::string errorText(int err);

// ------------------------------------------------------------- addresses

enum class Family : uint8_t { Any, V4, V6 };

struct Address {
  Family family = Family::V4;  // V4 or V6, never Any
  uint8_t ip[16] = {};         // network byte order; V4 uses the first 4 bytes
  uint16_t port = 0;           // host byte order
};

// The addresses of `host` (a name or a literal) for TCP, in the resolver's
// order; `family` Any: both. Throws NetError when there are none.
[[nodiscard]] std::vector<Address> resolve(const std::string& host, uint16_t port, Family family);
// `text` as an IPv4 or IPv6 literal ("10.0.0.1", "::1"); nullopt for a name.
[[nodiscard]] std::optional<Address> parseIp(const std::string& text) noexcept;

// --------------------------------------------------------------- sockets

// A TCP socket of that family (V4 or V6), non-blocking. -1 on failure (lastError()).
[[nodiscard]] Fd open(Family family) noexcept;
// Starts connecting `fd` to `to`: 0 once connected, else the error code -
// connectPending(err) means "in progress": wait writable, then socketError().
[[nodiscard]] int connect(Fd fd, const Address& to) noexcept;
void close(Fd fd) noexcept;  // -1: nothing
// > 0: bytes moved; 0: recv at end of stream; < 0: failed (lastError()).
[[nodiscard]] long recv(Fd fd, void* buf, size_t len) noexcept;
[[nodiscard]] long send(Fd fd, const void* buf, size_t len) noexcept;
[[nodiscard]] int socketError(Fd fd) noexcept;  // SO_ERROR: 0, or why a pending connect failed
void setNoDelay(Fd fd) noexcept;                // TCP_NODELAY; best effort

// ------------------------------------------------------------------- UDP

// A UDP socket of that family (V4 or V6), non-blocking and unbound: the first
// sendTo() binds it to an ephemeral port. -1 on failure (lastError()).
[[nodiscard]] Fd openUdp(Family family) noexcept;
// One datagram each. >= 0: its size (0 is a valid datagram); < 0: failed
// (lastError(); wouldBlock(err): none waiting / no room). `from` may be null.
[[nodiscard]] long sendTo(Fd fd, const void* buf, size_t len, const Address& to) noexcept;
[[nodiscard]] long recvFrom(Fd fd, void* buf, size_t len, Address* from) noexcept;

// --------------------------------------------------------------- waiting

constexpr short kReadable = 1, kWritable = 2, kError = 4;

struct PollFd {
  Fd fd;          // -1: ignored
  short events;   // kReadable | kWritable
  short revents;  // what is ready; kError: an error or a hang-up the next call reports
};

// Waits until one of `fds` is ready. > 0: entries ready; 0: timed out; < 0:
// failed (lastError()). timeoutMs < 0: forever. A connect that fails while
// waited on for kWritable must be reported (kWritable or kError), not left to
// the deadline. The library passes at most 5 entries (a connect race of 4
// sockets and the cancel fd); a backend should take at least 8.
[[nodiscard]] int poll(PollFd* fds, int n, int timeoutMs) noexcept;

// The wake pair, how another thread interrupts a poll(): readEnd becomes
// readable after wakeSignal(writeEnd) and stays so until wakeDrain(readEnd).
// Both ends are pollable by poll() above. Signalling an already signalled
// pair is harmless, and wakeSignal() may be called from any thread.
[[nodiscard]] bool wakePair(Fd& readEnd, Fd& writeEnd) noexcept;
void wakeSignal(Fd writeEnd) noexcept;
void wakeDrain(Fd readEnd) noexcept;

}  // namespace wa::net::sock
