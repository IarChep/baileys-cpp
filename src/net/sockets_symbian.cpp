// The native Symbian socket backend (net/sockets.h) for EKA2 (S60 3rd edition
// and later, Symbian^3, Anna, Belle): ESOCK's RSocketServ, RSocket,
// RHostResolver and RConnection directly, no P.I.P.S. / Open C in the path.
//
//   - an Fd indexes this file's table of native objects. One RSocketServ
//     session serves the process, shared (ShareAuto) because the library hands
//     connections between threads (the HTTP keep-alive pool); a request still
//     completes to the thread that issued it, and every call here waits for
//     its own;
//   - sockets are in ESOCK's non-blocking mode (KSONonBlockingIO): Connect,
//     Send and RecvOneOrMore complete at once, with KErrWouldBlock when they
//     would wait. A pending connect is finished when a second Connect answers
//     KErrAlreadyExists - Qt 4.8's native Symbian socket engine relies on the
//     same;
//   - poll() issues one KIOctlSelect per socket (ESOCK allows one ioctl per
//     socket at a time) and an RTimer, waits for the first to complete, then
//     cancels and drains the rest. Signals of requests that are not ours are
//     handed back to the thread, so polling from a thread with an active
//     scheduler (a UI thread) leaves its request semaphore balanced;
//   - the wake pair is no socket: poll() parks a TRequestStatus on it, and
//     wakeSignal() completes that from any thread (RThread::RequestComplete);
//   - error codes are Symbian's own (KErr*);
//   - sockets_symbian.h picks the network connection (access point); by
//     default ESOCK starts the system's default one on the first remote
//     connect. Loopback needs none.
// Link esock and insock (symbian-platform: the esock.dso and insock.dso
// import proxies); the app needs the NetworkServices capability.
#include <e32base.h>
#include <e32std.h>
#include <es_sock.h>
#include <in_sock.h>
#if __has_include(<commdbconnpref.h>)
#include <commdbconnpref.h>
#endif

#include <algorithm>
#include <cstring>
#include <vector>

#include "net/net.h"
#include "net/sockets.h"
#include "net/sockets_symbian.h"

namespace wa::net::sock {

namespace {

struct Socket {
  RSocket sock;
  TInetAddr peer;           // of a connect in progress
  bool connecting = false;  // finished by the second Connect in socketError()
  TPckgBuf<TUint> select;   // KIOctlSelect's flags, alive while poll() waits
};

// The wake pair's shared state; both ends point at it.
struct Wake {
  bool signalled = false;
  TRequestStatus* waiter = nullptr;  // a poll() parked on the read end
  TThreadId waiterThread;
  int ends = 2;
};

enum class Kind : uint8_t { Free, Socket, WakeRead, WakeWrite };

struct Entry {
  Kind kind = Kind::Free;
  Socket* socket = nullptr;
  Wake* wake = nullptr;
};

struct Net {
  RFastLock lock;
  RSocketServ server;
  RConnection* connection = nullptr;  // sockets_symbian.h's choice; null: implicit
  TInt error = KErrNone;              // why the session could not be made
  std::vector<Entry> table;

  Net() {
    error = lock.CreateLocal();
    // Bound to TCP/IP up front; message slots from the global pool (-1), as a
    // session shared by threads that each have requests outstanding needs.
    TSessionPref pref;
    pref.iAddrFamily = KAfInet;
    pref.iProtocol = KProtocolInetIp;
    if (error == KErrNone) error = server.Connect(pref, static_cast<TUint>(-1));
    if (error == KErrNone) error = server.ShareAuto();
  }
  // Process lifetime: torn down with the process, never by static destruction
  // (sockets may still be open in other threads at exit).
};

Net& net() {
  static Net* n = new Net;
  return *n;
}

class Locked {
 public:
  Locked() { net().lock.Wait(); }
  ~Locked() { net().lock.Signal(); }
  Locked(const Locked&) = delete;
  Locked& operator=(const Locked&) = delete;
};

thread_local TInt tLastError = KErrNone;

long fail(TInt err) noexcept {
  tLastError = err;
  return -1;
}

Fd add(const Entry& e) {
  Locked l;
  auto& t = net().table;
  for (size_t i = 0; i < t.size(); ++i)
    if (t[i].kind == Kind::Free) {
      t[i] = e;
      return static_cast<Fd>(i);
    }
  t.push_back(e);
  return static_cast<Fd>(t.size() - 1);
}

Entry entry(Fd fd) {
  Locked l;
  const auto& t = net().table;
  return fd >= 0 && static_cast<size_t>(fd) < t.size() ? t[static_cast<size_t>(fd)] : Entry{};
}

Socket* socketOf(Fd fd) {
  const Entry e = entry(fd);
  return e.kind == Kind::Socket ? e.socket : nullptr;
}

// A native call that completes at once (non-blocking mode), waited for so the
// thread's request semaphore stays balanced.
TInt finish(TRequestStatus& st) {
  User::WaitForRequest(st);
  return st.Int();
}

Address fromInet(const TInetAddr& a, bool unmapV4) {
  Address out;
  out.port = static_cast<uint16_t>(a.Port());
  if (a.Family() == KAfInet || (unmapV4 && a.IsV4Mapped())) {
    const TUint32 v4 = a.Address();  // host byte order; also the IPv4 of a v4-mapped address
    out.ip[0] = static_cast<uint8_t>(v4 >> 24);
    out.ip[1] = static_cast<uint8_t>(v4 >> 16);
    out.ip[2] = static_cast<uint8_t>(v4 >> 8);
    out.ip[3] = static_cast<uint8_t>(v4);
  } else {
    out.family = Family::V6;
    std::memcpy(out.ip, a.Ip6Address().u.iAddr8, 16);
  }
  return out;
}

TInetAddr toInet(const Address& a) {
  if (a.family == Family::V6) {
    TIp6Addr ip;
    std::memcpy(ip.u.iAddr8, a.ip, 16);
    return TInetAddr(ip, a.port);
  }
  const TUint32 v4 = (TUint32{a.ip[0]} << 24) | (TUint32{a.ip[1]} << 16) | (TUint32{a.ip[2]} << 8) | a.ip[3];
  return TInetAddr(v4, a.port);
}

// ASCII text (host names are ASCII; IDNs arrive in punycode) as a descriptor.
template <int N>
bool toDes(const std::string& s, TBuf<N>& out) {
  if (s.size() > N) return false;
  out.Zero();
  for (const char c : s) out.Append(static_cast<TChar>(static_cast<unsigned char>(c)));
  return true;
}

// poll()'s timer, one per thread.
struct ThreadTimer {
  RTimer timer;
  bool open = false;
  ThreadTimer() = default;
  ThreadTimer(const ThreadTimer&) = delete;
  ThreadTimer& operator=(const ThreadTimer&) = delete;
  ~ThreadTimer() {
    if (open) timer.Close();
  }
};
thread_local ThreadTimer tTimer;

// ESOCK select flags <-> kReadable / kWritable / kError.
TUint selectFlags(short events) {
  return KSockSelectExcept | ((events & kReadable) ? KSockSelectRead : 0) |
         ((events & kWritable) ? KSockSelectWrite : 0);
}
short revents(TUint flags, short events) {
  short r = 0;
  if ((flags & KSockSelectRead) && (events & kReadable)) r |= kReadable;
  if ((flags & KSockSelectWrite) && (events & kWritable)) r |= kWritable;
  if (flags & KSockSelectExcept) r |= kError;
  return r;
}

// Parks `st` on the wake pair; false when it is signalled already.
bool park(Wake& w, TRequestStatus& st) {
  Locked l;
  if (w.signalled) return false;
  st = KRequestPending;
  w.waiter = &st;
  w.waiterThread = RThread().Id();
  return true;
}

// Takes `st` back if wakeSignal() has not completed it, completing it here
// (KErrCancel) so it signals once either way.
void unpark(Wake& w, TRequestStatus& st) {
  Locked l;
  if (w.waiter != &st) return;
  w.waiter = nullptr;
  TRequestStatus* p = &st;
  User::RequestComplete(p, KErrCancel);
}

}  // namespace

// ------------------------------------------------------------------ setup

void startup() { (void)net(); }

// ------------------------------------------------------------------ errors

int lastError() noexcept { return tLastError; }
bool interrupted(int) noexcept { return false; }  // no signals interrupt ESOCK calls
bool wouldBlock(int err) noexcept { return err == KErrWouldBlock; }
bool connectPending(int err) noexcept { return err == KErrWouldBlock; }

std::string errorText(int err) {
  const char* what = nullptr;
  switch (err) {
    case KErrNotFound: what = "not found"; break;
    case KErrGeneral: what = "general error"; break;
    case KErrCancel: what = "cancelled"; break;
    case KErrNoMemory: what = "out of memory"; break;
    case KErrNotSupported: what = "not supported"; break;
    case KErrArgument: what = "bad argument"; break;
    case KErrBadHandle: what = "bad handle"; break;
    case KErrAlreadyExists: what = "already exists"; break;
    case KErrInUse: what = "in use"; break;
    case KErrServerTerminated: what = "socket server terminated"; break;
    case KErrServerBusy: what = "socket server busy"; break;
    case KErrNotReady: what = "not ready (no network)"; break;
    case KErrAccessDenied: what = "access denied"; break;
    case KErrPermissionDenied: what = "permission denied (the app needs the NetworkServices capability)"; break;
    case KErrEof: what = "end of stream"; break;
    case KErrTimedOut: what = "timed out"; break;
    case KErrCouldNotConnect: what = "connection refused"; break;
    case KErrDisconnected: what = "disconnected"; break;
    case KErrAbort: what = "aborted"; break;
    case KErrWouldBlock: what = "would block"; break;
    case KErrNetUnreach: what = "network unreachable"; break;
    case KErrHostUnreach: what = "host unreachable"; break;
    case KErrConnectionTerminated: what = "network connection terminated"; break;
    default: break;
  }
  return std::string(what ? what : "Symbian error") + " (" + std::to_string(err) + ")";
}

// ------------------------------------------------------------- addresses

Result<std::vector<Address>> resolve(const std::string& host, uint16_t port, Family family) {
  if (auto ip = parseIp(host)) {  // a literal needs no lookup
    if (family != Family::Any && ip->family != family) return netError("cannot resolve " + host + ": wrong family");
    ip->port = port;
    return {*ip};
  }
  TBuf<255> name;
  if (!toDes(host, name)) return netError("cannot resolve " + host + ": name too long");
  Net& n = net();
  if (n.error != KErrNone) return netError("cannot resolve " + host + ": " + errorText(n.error));
  RHostResolver resolver;
  TInt err;
  {
    Locked l;
    err = n.connection ? resolver.Open(n.server, KAfInet, KProtocolInetUdp, *n.connection)
                       : resolver.Open(n.server, KAfInet, KProtocolInetUdp);
  }
  if (err != KErrNone) return netError("cannot resolve " + host + ": " + errorText(err));
  std::vector<Address> out;
  TNameEntry result;
  TRequestStatus st;
  resolver.GetByName(name, result, st);
  for (err = finish(st); err == KErrNone; err = finish(st)) {
    Address a = fromInet(TInetAddr::Cast(result().iAddr), true);
    a.port = port;
    if (family == Family::Any || a.family == family) out.push_back(a);
    resolver.Next(result, st);
  }
  resolver.Close();
  // KErrNotFound ends the list; before any address it means "no such name".
  if (out.empty()) return netError("cannot resolve " + host + ": " + errorText(err));
  return out;
}

std::optional<Address> parseIp(const std::string& text) noexcept {
  TBuf<64> buf;
  if (text.empty() || !toDes(text, buf)) return std::nullopt;
  // TInetAddr::Input takes forms inet_pton does not ("10.1", "fe80::1%1"):
  // only dotted quads and colon forms count as literals here.
  const bool dotted = std::count(text.begin(), text.end(), '.') == 3 && text.find(':') == std::string::npos;
  const bool colon = text.find(':') != std::string::npos && text.find('%') == std::string::npos;
  if (!dotted && !colon) return std::nullopt;
  TInetAddr a;
  if (a.Input(buf) != KErrNone) return std::nullopt;
  return fromInet(a, false);
}

// --------------------------------------------------------------- sockets

namespace {

// A non-blocking ESOCK socket: KSockStream + TCP or KSockDatagram + UDP.
Fd openSocket(TUint type, TUint protocol) noexcept {
  Net& n = net();
  if (n.error != KErrNone) return static_cast<Fd>(fail(n.error));
  auto* s = new Socket;
  TInt err;
  {
    Locked l;
    err = n.connection ? s->sock.Open(n.server, KAfInet, type, protocol, *n.connection)
                       : s->sock.Open(n.server, KAfInet, type, protocol);
  }
  if (err == KErrNone) {
    err = s->sock.SetOpt(KSONonBlockingIO, KSOLSocket);
    if (err != KErrNone) s->sock.Close();
  }
  if (err != KErrNone) {
    delete s;
    return static_cast<Fd>(fail(err));
  }
  return add({Kind::Socket, s, nullptr});
}

}  // namespace

// KAfInet is the protocol family of IPv4 and IPv6 alike.
Fd open(Family) noexcept { return openSocket(KSockStream, KProtocolInetTcp); }

int connect(Fd fd, const Address& to) noexcept {
  Socket* s = socketOf(fd);
  if (!s) return KErrBadHandle;
  s->peer = toInet(to);
  TRequestStatus st;
  s->sock.Connect(s->peer, st);
  TInt err = finish(st);
  if (err == KErrAlreadyExists) err = KErrNone;
  s->connecting = err == KErrWouldBlock;
  return err;
}

void close(Fd fd) noexcept {
  Entry e;
  {
    Locked l;
    auto& t = net().table;
    if (fd < 0 || static_cast<size_t>(fd) >= t.size()) return;
    e = t[static_cast<size_t>(fd)];
    t[static_cast<size_t>(fd)] = Entry{};
    if (e.wake && --e.wake->ends > 0) e.wake = nullptr;  // the other end still uses it
  }
  if (e.socket) {
    e.socket->sock.Close();  // cancels whatever is outstanding
    delete e.socket;
  }
  delete e.wake;
}

long recv(Fd fd, void* buf, size_t len) noexcept {
  Socket* s = socketOf(fd);
  if (!s) return fail(KErrBadHandle);
  TPtr8 into(static_cast<TUint8*>(buf), 0, static_cast<TInt>(std::min<size_t>(len, KMaxTInt)));
  TSockXfrLength got;
  TRequestStatus st;
  s->sock.RecvOneOrMore(into, 0, st, got);
  switch (const TInt err = finish(st)) {
    case KErrNone: return into.Length();
    case KErrEof: return 0;
    default: return fail(err);
  }
}

long send(Fd fd, const void* buf, size_t len) noexcept {
  Socket* s = socketOf(fd);
  if (!s) return fail(KErrBadHandle);
  if (len == 0) return 0;
  const TPtrC8 data(static_cast<const TUint8*>(buf), static_cast<TInt>(std::min<size_t>(len, KMaxTInt)));
  TSockXfrLength sent;
  TRequestStatus st;
  s->sock.Send(data, 0, st, sent);
  const TInt err = finish(st);
  // A non-blocking send that took part of the data says so in `sent`.
  if (err == KErrNone) return sent() > 0 ? sent() : data.Length();
  if (err == KErrWouldBlock && sent() > 0) return sent();
  return fail(err);
}

int socketError(Fd fd) noexcept {
  Socket* s = socketOf(fd);
  if (!s) return KErrBadHandle;
  TInt err = KErrNone;
  (void)s->sock.GetOpt(KSOSelectLastError, KSOLSocket, err);
  if (err != KErrNone) return err;
  if (s->connecting) {
    TRequestStatus st;
    s->sock.Connect(s->peer, st);
    err = finish(st);
    if (err == KErrAlreadyExists || err == KErrNone) {
      s->connecting = false;
      return KErrNone;
    }
  }
  return err;
}

// ------------------------------------------------------------------- UDP

Fd openUdp(Family) noexcept { return openSocket(KSockDatagram, KProtocolInetUdp); }

long sendTo(Fd fd, const void* buf, size_t len, const Address& to) noexcept {
  Socket* s = socketOf(fd);
  if (!s) return fail(KErrBadHandle);
  const TPtrC8 data(static_cast<const TUint8*>(buf), static_cast<TInt>(std::min<size_t>(len, KMaxTInt)));
  TInetAddr addr = toInet(to);
  TSockXfrLength sent;
  TRequestStatus st;
  s->sock.SendTo(data, addr, 0, st, sent);
  const TInt err = finish(st);
  return err == KErrNone ? data.Length() : fail(err);
}

long recvFrom(Fd fd, void* buf, size_t len, Address* from) noexcept {
  Socket* s = socketOf(fd);
  if (!s) return fail(KErrBadHandle);
  TPtr8 into(static_cast<TUint8*>(buf), 0, static_cast<TInt>(std::min<size_t>(len, KMaxTInt)));
  TInetAddr addr;
  TRequestStatus st;
  s->sock.RecvFrom(into, addr, 0, st);
  if (const TInt err = finish(st); err != KErrNone) return fail(err);
  if (from) *from = fromInet(addr, true);
  return into.Length();
}

void setNoDelay(Fd fd) noexcept {
  if (Socket* s = socketOf(fd)) (void)s->sock.SetOpt(KSoTcpNoDelay, KSolInetTcp, 1);
}

// --------------------------------------------------------------- waiting

int poll(PollFd* fds, int n, int timeoutMs) noexcept {
  constexpr int kMax = 8;
  if (n < 0 || n > kMax) return static_cast<int>(fail(KErrArgument));
  Entry ent[kMax];
  int ready = 0;
  // What is ready without waiting: a signalled wake pair, a write end, and -
  // for a zero timeout - the sockets' current state (one synchronous call).
  for (int i = 0; i < n; ++i) {
    fds[i].revents = 0;
    if (fds[i].fd < 0 || fds[i].events == 0) continue;
    ent[i] = entry(fds[i].fd);
    switch (ent[i].kind) {
      case Kind::Free: fds[i].revents = kError; break;
      case Kind::WakeWrite: fds[i].revents = fds[i].events & kWritable; break;
      case Kind::WakeRead: {
        Locked l;
        if (ent[i].wake->signalled) fds[i].revents = fds[i].events & kReadable;
        break;
      }
      case Kind::Socket:
        if (timeoutMs == 0) {
          TInt flags = 0;
          if (ent[i].socket->sock.GetOpt(KSOSelectPoll, KSOLSocket, flags) != KErrNone) flags = KSockSelectExcept;
          fds[i].revents = revents(static_cast<TUint>(flags), fds[i].events);
        }
        break;
    }
    if (fds[i].revents) ++ready;
  }
  if (ready || timeoutMs == 0) return ready;

  // The timer first: without one there is no deadline, and nothing is issued yet.
  if (timeoutMs > 0 && !tTimer.open) {
    if (const TInt err = tTimer.timer.CreateLocal(); err != KErrNone) return static_cast<int>(fail(err));
    tTimer.open = true;
  }
  // Wait: one request per socket and parked wake pair, plus the timer.
  TRequestStatus st[kMax + 1];
  int slot[kMax];  // fds[i] -> st[], or -1
  int requests = 0;
  for (int i = 0; i < n; ++i) {
    slot[i] = -1;
    if (fds[i].fd < 0 || fds[i].events == 0) continue;
    if (ent[i].kind == Kind::Socket) {
      Socket& s = *ent[i].socket;
      s.select() = selectFlags(fds[i].events);
      s.sock.Ioctl(KIOctlSelect, st[requests], &s.select, KSOLSocket);
      slot[i] = requests++;
    } else if (ent[i].kind == Kind::WakeRead && (fds[i].events & kReadable)) {
      TRequestStatus& r = st[requests];
      if (!park(*ent[i].wake, r)) {  // signalled since the first pass: complete it ourselves
        r = KRequestPending;
        TRequestStatus* p = &r;
        User::RequestComplete(p, KErrNone);
      }
      slot[i] = requests++;
    }
  }
  int timerSlot = -1;
  if (timeoutMs > 0) {
    // RTimer takes 32-bit microseconds; a longer wait returns 0 early, which
    // the library's waits treat as "check the deadline and poll again".
    const int ms = std::min(timeoutMs, 30 * 60 * 1000);
    tTimer.timer.HighRes(st[requests], TTimeIntervalMicroSeconds32(ms * 1000));
    timerSlot = requests++;
  }
  if (requests == 0) return 0;

  // Each request of ours signals the thread exactly once; consume exactly
  // that many signals and give back any other request's.
  auto anyPending = [&] {
    for (int k = 0; k < requests; ++k)
      if (st[k] == KRequestPending) return true;
    return false;
  };
  auto allPending = [&] {
    for (int k = 0; k < requests; ++k)
      if (st[k] != KRequestPending) return false;
    return true;
  };
  int waits = 0;
  while (allPending()) {
    User::WaitForAnyRequest();
    ++waits;
  }
  for (int i = 0; i < n; ++i) {
    if (slot[i] < 0 || st[slot[i]] != KRequestPending) continue;
    if (ent[i].kind == Kind::Socket) ent[i].socket->sock.CancelIoctl();
    else unpark(*ent[i].wake, st[slot[i]]);
  }
  if (timerSlot >= 0 && st[timerSlot] == KRequestPending) tTimer.timer.Cancel();
  while (anyPending()) {
    User::WaitForAnyRequest();
    ++waits;
  }
  for (; waits < requests; ++waits) User::WaitForAnyRequest();
  for (; waits > requests; --waits) RThread().RequestSignal();

  for (int i = 0; i < n; ++i) {
    if (slot[i] < 0) continue;
    const TInt r = st[slot[i]].Int();
    if (ent[i].kind == Kind::Socket) {
      if (r == KErrNone) fds[i].revents = revents(ent[i].socket->select(), fds[i].events);
      else if (r != KErrCancel) fds[i].revents = kError;  // the socket failed: the next call reports it
    } else if (r == KErrNone) {
      fds[i].revents = kReadable;
    }
    if (fds[i].revents) ++ready;
  }
  return ready;
}

bool wakePair(Fd& readEnd, Fd& writeEnd) noexcept {
  auto* w = new Wake;
  readEnd = add({Kind::WakeRead, nullptr, w});
  writeEnd = add({Kind::WakeWrite, nullptr, w});
  return true;
}

void wakeSignal(Fd writeEnd) noexcept {
  Locked l;
  auto& t = net().table;
  if (writeEnd < 0 || static_cast<size_t>(writeEnd) >= t.size()) return;
  Wake* w = t[static_cast<size_t>(writeEnd)].wake;
  if (!w || w->signalled) return;
  w->signalled = true;
  if (!w->waiter) return;
  RThread waiter;
  if (waiter.Open(w->waiterThread) == KErrNone) {
    waiter.RequestComplete(w->waiter, KErrNone);  // nulls w->waiter
    waiter.Close();
  }
}

void wakeDrain(Fd readEnd) noexcept {
  const Entry e = entry(readEnd);
  if (!e.wake) return;
  Locked l;
  e.wake->signalled = false;
}

// ------------------------------------------------------------ connection

namespace symbian {

namespace {
// Makes `next` (an open connection, or null) the one new sockets use.
void swapConnection(RConnection* next) {
  RConnection* old;
  {
    Locked l;
    old = net().connection;
    net().connection = next;
  }
  // Sockets opened on the old connection keep the bearer they hold.
  if (old) {
    old->Close();
    delete old;
  }
}
}  // namespace

TInt useConnection(RConnection& connection) noexcept {
  Net& n = net();
  if (n.error != KErrNone) return n.error;
  TName name;
  TInt err = connection.Name(name);
  if (err != KErrNone) return err;
  auto* mine = new RConnection;
  err = mine->Open(n.server, name);  // the same connection, in the shared session
  if (err != KErrNone) {
    delete mine;
    return err;
  }
  swapConnection(mine);
  return KErrNone;
}

#if __has_include(<commdbconnpref.h>)
TInt useAccessPoint(TUint32 iapId) noexcept {
  Net& n = net();
  if (n.error != KErrNone) return n.error;
  auto* mine = new RConnection;
  TInt err = mine->Open(n.server);
  if (err == KErrNone) {
    TCommDbConnPref pref;
    pref.SetIapId(iapId);
    pref.SetDialogPreference(ECommDbDialogPrefDoNotPrompt);
    err = mine->Start(pref);
    if (err != KErrNone) mine->Close();
  }
  if (err != KErrNone) {
    delete mine;
    return err;
  }
  swapConnection(mine);
  return KErrNone;
}
#endif

void useDefaultConnection() noexcept { swapConnection(nullptr); }

}  // namespace symbian

}  // namespace wa::net::sock
