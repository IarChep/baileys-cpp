#pragma once
// Symbian only (BAILEYS_NET_BACKEND=symbian): which network connection the
// native socket backend uses - sockets_symbian.cpp, ESOCK with no P.I.P.S.
//
// Without a call here, sockets and DNS use ESOCK's implicit connection: the
// first connect to a remote host starts the system's default connection,
// which can ask the user for an access point. An app that manages its
// connection - its own access point setting, a destination (SNAP), or Qt's
// QNetworkSession - hands it over, and the library never asks.
//
// The choice applies to sockets and lookups opened after the call; open ones
// keep theirs. The app needs the NetworkServices capability either way.
#include <es_sock.h>

namespace wa::net::sock::symbian {

// Joins `connection`, which the app has started (RConnection::Start with any
// preferences): the backend opens its own handle to the same connection in
// its socket server session, so the app may close `connection` afterwards
// without the library losing the bearer. KErrNone or a Symbian error.
[[nodiscard]] TInt useConnection(RConnection& connection) noexcept;

#if __has_include(<commdbconnpref.h>)
// Starts a connection to access point `iapId` (CommDB IAP id) without the
// access point dialog, and uses it. Blocks until the bearer is up, or failed.
[[nodiscard]] TInt useAccessPoint(TUint32 iapId) noexcept;
#endif

// Back to the implicit default connection.
void useDefaultConnection() noexcept;

}  // namespace wa::net::sock::symbian
