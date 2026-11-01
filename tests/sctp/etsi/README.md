# ETSI TS 102 369 conformance (SCTP)

The test purposes of ETSI TS 102 369, as implemented in packetdrill by
[nplab/ETSI-SCTP-Conformance-Testsuite](https://github.com/nplab/ETSI-SCTP-Conformance-Testsuite)
(BSD-2-Clause, (c) 2015 Julian Cordes, Nils Frenking, Jens Hoelscher, Michael Tuexen; notice in
[LICENSE](LICENSE)),
translated line by line onto `PacketScript` (`tests/sctp/packet_script.h`). Test
`Etsi.SCTP_AS_V_1_1_1` is script `sctp-as-tests/sctp-as-v-1-1-1.pkt`, and so on.

Translation rules:

- Socket calls become `Association` calls: `connect()` → `connect`, `close()` /
  `shutdown(SHUT_WR)` → `shutdown`, `write()` → `send`, `getsockopt(SO_ERROR)` →
  the `onAborted` / `onClosed` callbacks, `SCTP_STATUS` streams → `metrics()`.
- `setsockopt(SCTP_RTOINFO)` / `SCTP_INITMSG` become `Options` (`rtoInfo()`,
  `outboundStreams`, `maxInboundStreams`).
- packetdrill's TSNs are relative to the TSN in our INIT / INIT ACK:
  `cum_tsn=0` is `PacketScript::cumAck()`.
- Timing is exact on virtual time (1 ms tolerance); a `*` line is expected when
  the timer that sends it fires.
- Lines under `#ifdef FreeBSD` / `#ifdef Linux` that differ are stack choices,
  not part of the TP; where they differ the RFC 9260 behaviour is taken.

| Group | File | Status |
|---|---|---|
| AS (association setup) | `as_tests.cpp` | 28 pass; `V_1_11_1`, `V_1_11_2` need the data path (Task 4) |
| AT (association termination) | `at_tests.cpp` | 9 pass; `I_2_3`, `I_2_7_2`, `I_2_7_3`, `I_2_8`, `I_2_9`, `I_2_10`, `V_2_14` need the data path (Task 4) |
| IMH (invalid message handling) | `imh_tests.cpp` | 10 pass |
| DM (duplicated messages) | `dm_tests.cpp` | 15 pass |
| E (errors) | `e_tests.cpp` | 4 pass; `I_6_3`, `O_6_2` need the data path (Task 4) |
| D, A, FH, M, BDC, RT | — | data transfer, acknowledgement, fault handling, multi-homing, bundling, retransmission: Tasks 4–5 |

Deviations from the scripts:

- `SCTP_AS_I_1_3_2`: FreeBSD's ABORT after giving up on the COOKIE ECHO is not
  sent (Linux doesn't either; RFC 9260 §5.1 C only reports the failure upward).
- `SCTP_IMH_I_3_2`: the script's last line (FreeBSD retrying the INIT after it
  reported ECONNREFUSED) contradicts the TP; the association ends at the ABORT.
- `SCTP_DM_O_4_4`: the DATA/SACK exchange after the duplicate COOKIE ACK is
  left to the data-path tests; the TP's point (duplicate ignored) is checked.
- `SCTP_AS_V_1_12_1`, `SCTP_AS_I_1_12_2`: a Host Name Address is answered with
  ABORT + Unresolvable Address (RFC 9260 §5.1.2 lets the receiver abort; this
  stack has no resolver, and runs over one DTLS/UDP path anyway).
