//! Line protocol on stdin/stdout, see tests/voip/mlow/rust_ref.h.
//!
//!   version                         -> "<rev>\n"
//!   reset                           -> "ok\n"
//!   encode-f32 <n> + n * 960 f32le  -> n * (u32le len, bytes); len 0xffffffff = error
//!   encode-i16 <n> + n * 960 i16le  -> likewise
//!   decode <red> <n> + n * (u32le len, bytes) -> n * (u32le samples, f32le pcm, 4 report bytes)
//!     A decode that panics answers samples = 0xfffffffe (no pcm, no report) and the decoder is
//!     replaced by a fresh one, so a differential run can resynchronize.
//!   bench <reps> <n> + n * 960 i16le -> "<encode ns/frame> <decode ns/frame>\n": a fresh
//!     encoder and decoder over the frames, reps times, for bench/mlow_bench.cpp
use std::io::{self, BufRead, Read, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::Instant;
use wacore::voip::mlow::{MlowDecoder, MlowEncoder};

const FRAME: usize = 960;
const ERROR: u32 = 0xffff_ffff;
const PANICKED: u32 = 0xffff_fffe;

fn write_packet(out: &mut impl Write, r: Result<(), impl std::fmt::Debug>, packet: &[u8]) -> io::Result<()> {
    if r.is_err() {
        return out.write_all(&ERROR.to_le_bytes());
    }
    out.write_all(&(packet.len() as u32).to_le_bytes())?;
    out.write_all(packet)
}

fn main() -> io::Result<()> {
    std::panic::set_hook(Box::new(|_| {})); // a decode panic is answered, not printed
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let mut enc = MlowEncoder::new();
    let mut dec = MlowDecoder::new();
    let mut line = String::new();
    loop {
        line.clear();
        if input.read_line(&mut line)? == 0 {
            return Ok(());
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.as_slice() {
            ["version"] => writeln!(out, "0d1373a8")?,
            ["reset"] => {
                enc.reset();
                dec.reset();
                writeln!(out, "ok")?;
            }
            ["encode-f32", n] => {
                for _ in 0..n.parse::<usize>().unwrap() {
                    let mut raw = vec![0u8; FRAME * 4];
                    input.read_exact(&mut raw)?;
                    let pcm: Vec<f32> =
                        raw.chunks_exact(4).map(|b| f32::from_le_bytes(b.try_into().unwrap())).collect();
                    let mut packet = Vec::new();
                    let r = enc.encode_into(&pcm, &mut packet);
                    write_packet(&mut out, r, &packet)?;
                    out.flush()?;
                }
            }
            ["encode-i16", n] => {
                for _ in 0..n.parse::<usize>().unwrap() {
                    let mut raw = vec![0u8; FRAME * 2];
                    input.read_exact(&mut raw)?;
                    let pcm: Vec<i16> =
                        raw.chunks_exact(2).map(|b| i16::from_le_bytes(b.try_into().unwrap())).collect();
                    let mut packet = Vec::new();
                    let r = enc.encode_i16_into(&pcm, &mut packet);
                    write_packet(&mut out, r, &packet)?;
                    out.flush()?;
                }
            }
            ["decode", red, n] => {
                dec.set_redundancy(red.parse().unwrap());
                for _ in 0..n.parse::<usize>().unwrap() {
                    let mut len = [0u8; 4];
                    input.read_exact(&mut len)?;
                    let mut payload = vec![0u8; u32::from_le_bytes(len) as usize];
                    input.read_exact(&mut payload)?;
                    let Ok(pcm) = catch_unwind(AssertUnwindSafe(|| dec.decode(&payload))) else {
                        dec = MlowDecoder::new();
                        dec.set_redundancy(red.parse().unwrap());
                        out.write_all(&PANICKED.to_le_bytes())?;
                        out.flush()?;
                        continue;
                    };
                    out.write_all(&(pcm.len() as u32).to_le_bytes())?;
                    for s in &pcm {
                        out.write_all(&s.to_le_bytes())?;
                    }
                    let r = dec.take_frame_report();
                    out.write_all(&[r.decoded, r.concealed, r.off_point, r.inactive_or_sid])?;
                    out.flush()?;
                }
            }
            ["bench", reps, n] => {
                let (reps, n) = (reps.parse::<usize>().unwrap(), n.parse::<usize>().unwrap());
                let mut raw = vec![0u8; n * FRAME * 2];
                input.read_exact(&mut raw)?;
                let pcm: Vec<i16> =
                    raw.chunks_exact(2).map(|b| i16::from_le_bytes(b.try_into().unwrap())).collect();
                let mut packets = vec![Vec::new(); n];
                let (mut enc_ns, mut dec_ns) = (0u128, 0u128);
                for _ in 0..reps {
                    let mut e = MlowEncoder::new();
                    let t = Instant::now();
                    for (f, p) in packets.iter_mut().enumerate() {
                        e.encode_i16_into(&pcm[f * FRAME..(f + 1) * FRAME], p).unwrap();
                    }
                    enc_ns += t.elapsed().as_nanos();
                    let mut d = MlowDecoder::new();
                    let t = Instant::now();
                    for p in &packets {
                        std::hint::black_box(d.decode(p));
                    }
                    dec_ns += t.elapsed().as_nanos();
                }
                let frames = (reps * n) as u128;
                writeln!(out, "{} {}", enc_ns / frames, dec_ns / frames)?;
            }
            other => panic!("bad command {other:?}"),
        }
        out.flush()?;
    }
}
