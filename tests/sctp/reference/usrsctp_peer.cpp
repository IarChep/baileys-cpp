#include "reference/usrsctp_peer.h"

#include <usrsctp.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <map>
#include <stdexcept>

namespace wa::sctp::test {
namespace {

constexpr auto kTick = std::chrono::milliseconds(10);

// usrsctp knows an endpoint by an address token. Its associations outlive the
// endpoint (an aborted or closing one keeps its timers), so tokens are never
// reused and output for a token whose endpoint is gone is dropped.
std::map<uintptr_t, UsrsctpEndpoint*>& live() {
  static std::map<uintptr_t, UsrsctpEndpoint*> m;
  return m;
}

int connOutput(void* addr, void* buffer, size_t length, uint8_t, uint8_t) {
  const auto it = live().find(reinterpret_cast<uintptr_t>(addr));
  if (it != live().end()) it->second->onOutput(buffer, length);
  return 0;
}

int receiveCb(struct socket*, union sctp_sockstore, void* data, size_t datalen, struct sctp_rcvinfo rcv, int flags,
              void* ulpInfo) {
  if (data) {
    static_cast<UsrsctpEndpoint*>(ulpInfo)->onReceive(data, datalen, rcv.rcv_sid, ntohl(rcv.rcv_ppid), flags,
                                                      (rcv.rcv_flags & SCTP_UNORDERED) != 0);
    std::free(data);
  }
  return 1;
}

void initOnce() {
  static const bool done = [] {
    usrsctp_init_nothreads(0, connOutput, nullptr);
    usrsctp_sysctl_set_sctp_ecn_enable(0);
    return true;
  }();
  (void)done;
}

sockaddr_conn addressOf(void* token, uint16_t port) {
  sockaddr_conn a{};
  a.sconn_family = AF_CONN;
#ifdef HAVE_SCONN_LEN
  a.sconn_len = sizeof a;
#endif
  a.sconn_port = htons(port);
  a.sconn_addr = token;
  return a;
}

void subscribeAssocChange(struct socket* s) {
  sctp_event ev{};
  ev.se_assoc_id = SCTP_ALL_ASSOC;
  ev.se_on = 1;
  ev.se_type = SCTP_ASSOC_CHANGE;
  usrsctp_setsockopt(s, IPPROTO_SCTP, SCTP_EVENT, &ev, sizeof ev);
}

}  // namespace

UsrsctpEndpoint::UsrsctpEndpoint(Role role, Clock::time_point start, uint16_t port)
    : role_(role), port_(port), lastTick_(start) {
  initOnce();
  static uintptr_t nextToken = 1;
  token_ = reinterpret_cast<void*>(nextToken++);
  live()[reinterpret_cast<uintptr_t>(token_)] = this;
  usrsctp_register_address(token_);
  sock_ = usrsctp_socket(AF_CONN, SOCK_STREAM, IPPROTO_SCTP, receiveCb, nullptr, 0, this);
  if (!sock_) throw std::runtime_error("usrsctp_socket failed");
  usrsctp_set_non_blocking(sock_, 1);
  subscribeAssocChange(sock_);
  sockaddr_conn self = addressOf(token_, port_);
  if (usrsctp_bind(sock_, reinterpret_cast<sockaddr*>(&self), sizeof self) < 0)
    throw std::runtime_error("usrsctp_bind failed");
  if (role_ == Role::Server && usrsctp_listen(sock_, 1) < 0) throw std::runtime_error("usrsctp_listen failed");
}

UsrsctpEndpoint::~UsrsctpEndpoint() {
  if (accepted_) usrsctp_close(accepted_);
  if (sock_) usrsctp_close(sock_);
  usrsctp_deregister_address(token_);
  live().erase(reinterpret_cast<uintptr_t>(token_));
}

void UsrsctpEndpoint::connect() {
  sockaddr_conn peer = addressOf(token_, port_);  // AF_CONN: the remote is our own token (see header)
  if (usrsctp_connect(sock_, reinterpret_cast<sockaddr*>(&peer), sizeof peer) < 0 && errno != EINPROGRESS)
    throw std::runtime_error("usrsctp_connect failed");
}

bool UsrsctpEndpoint::send(uint16_t stream, uint32_t ppid, const Bytes& data, bool unordered) {
  struct socket* s = role_ == Role::Server ? accepted_ : sock_;
  if (!s) return false;
  sctp_sndinfo info{};
  info.snd_sid = stream;
  info.snd_ppid = htonl(ppid);
  info.snd_flags = unordered ? SCTP_UNORDERED : 0;
  return usrsctp_sendv(s, data.data(), data.size(), nullptr, 0, &info, sizeof info, SCTP_SENDV_SNDINFO, 0) >= 0;
}

void UsrsctpEndpoint::tryAccept() {
  if (role_ != Role::Server || accepted_) return;
  accepted_ = usrsctp_accept(sock_, nullptr, nullptr);
  if (accepted_) usrsctp_set_non_blocking(accepted_, 1);
}

void UsrsctpEndpoint::tick(Clock::time_point now) {
  const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - lastTick_).count();
  if (ms > 0) {
    usrsctp_handle_timers(static_cast<uint32_t>(ms));
    lastTick_ += std::chrono::milliseconds(ms);
  }
}

void UsrsctpEndpoint::deliver(std::span<const uint8_t> packet, Clock::time_point now) {
  tick(now);
  usrsctp_conninput(token_, packet.data(), packet.size(), 0);
  tryAccept();
}

std::optional<Clock::time_point> UsrsctpEndpoint::deadline() { return lastTick_ + kTick; }

void UsrsctpEndpoint::fire(Clock::time_point now) {
  tick(now);
  tryAccept();
}

size_t UsrsctpEndpoint::drain(std::span<uint8_t> out, Clock::time_point) {
  if (outbox_.empty()) return 0;
  const Bytes p = std::move(outbox_.front());
  outbox_.pop_front();
  std::copy(p.begin(), p.end(), out.begin());
  return p.size();
}

void UsrsctpEndpoint::onOutput(const void* buffer, size_t length) {
  const auto* b = static_cast<const uint8_t*>(buffer);
  outbox_.emplace_back(b, b + length);
}

void UsrsctpEndpoint::onReceive(const void* data, size_t length, uint16_t stream, uint32_t ppid, int flags,
                                bool unordered) {
  if (flags & MSG_NOTIFICATION) {
    const auto* n = static_cast<const sctp_notification*>(data);
    if (n->sn_header.sn_type == SCTP_ASSOC_CHANGE && n->sn_assoc_change.sac_state == SCTP_COMM_UP) established_ = true;
    return;
  }
  const auto* b = static_cast<const uint8_t*>(data);
  messages_.push_back({stream, ppid, Bytes(b, b + length), unordered});
}

}  // namespace wa::sctp::test
