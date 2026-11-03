# VoIP test vectors

Copied unmodified from [meowcaller](https://github.com/purpshell/meowcaller)
@ `c48c3e2a243c672c942cbf0c941d14161720d540` (MIT, © 2026 Rajeh Taher), whose
vectors are derived from whatsapp-rust `wacore/src/voip` (MIT, © 2025 João Lucas
de Oliveira Lopes). All inputs are synthetic (no real keys, numbers or media).

| File | Source path | SHA-256 |
|---|---|---|
| `srtp_kats.json` | `srtp/testdata/kats.json` | `d76daf68d4a0406e74fdb269a4913c8aeb27abe37a19a2f9b16e95493b6d7d29` |
| `rtp_kats.json` | `rtp/testdata/kats.json` | `8be18dd14c52334ef24c5c6b0b2f9951534d6cec98f0f5b6c541e1606da7707e` |
| `stun_kats.json` | `stun/testdata/kats.json` | `d76daf68d4a0406e74fdb269a4913c8aeb27abe37a19a2f9b16e95493b6d7d29` |

`x264_160x120_30f.h264` is not from meowcaller: real encoder output for the H.264 tests, made with
`ffmpeg -f lavfi -i testsrc=size=160x120:rate=15 -t 2 -pix_fmt yuv420p -c:v libx264 -profile:v baseline -tune zerolatency -g 10 -bsf:v h264_mp4toannexb -f h264 x264_160x120_30f.h264`
(30 pictures, an IDR every 10, x264's SEI in the first).
