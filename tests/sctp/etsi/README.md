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
| AS (association setup) | `as_tests.cpp` | 30 pass |
| AT (association termination) | `at_tests.cpp` | 16 pass |
| IMH (invalid message handling) | `imh_tests.cpp` | 10 pass |
| DM (duplicated messages) | `dm_tests.cpp` | 15 pass |
| E (errors) | `e_tests.cpp` | 6 pass |
| BDC (bundling), D (data), A (acknowledgement), M (miscellaneous) | `data_tests.cpp` | 8 + 12 + 3 + 4 pass |
| RT (retransmission timer), FH (fault handling) | `rt_fh_tests.cpp` | 2 + 7 pass; `RT_I_11_3` (two destination addresses) and `FH_O_5_3_5` (multicast source) N/A |
| multi-homing TPs | — | N/A: single-homed over one DTLS/UDP path |

Deviations from the scripts:

- `SCTP_AS_I_1_3_2`: FreeBSD's ABORT after giving up on the COOKIE ECHO is not
  sent (Linux doesn't either; RFC 9260 §5.1 C only reports the failure upward).
- `SCTP_IMH_I_3_2`: the script's last line (FreeBSD retrying the INIT after it
  reported ECONNREFUSED) contradicts the TP; the association ends at the ABORT.
- `SCTP_DM_O_4_4`: the DATA/SACK exchange after the duplicate COOKIE ACK is
  left to the data-path tests; the TP's point (duplicate ignored) is checked.
- `SCTP_BDC_I_7_2`, `SCTP_BDC_I_7_3`: the ABORT FreeBSD sends after discarding
  the illegally bundled packet is not part of the TP.
- `SCTP_AT_I_2_8`, `SCTP_A_O_9_3`: FreeBSD's extra SHUTDOWN / SACK copies are
  not part of the TP; one SHUTDOWN + SACK per DATA packet (§9.2), one SACK (§6.2).
- Delayed SACK (§6.2): the first DATA of an association, a gap and a duplicate
  are acknowledged at once, otherwise every second packet or after 200 ms -
  what the scripts' timings show.
- `SCTP_AS_V_1_12_1`, `SCTP_AS_I_1_12_2`: a Host Name Address is answered with
  ABORT + Unresolvable Address (RFC 9260 §5.1.2 lets the receiver abort; this
  stack has no resolver, and runs over one DTLS/UDP path anyway).
