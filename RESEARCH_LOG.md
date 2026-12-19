# GFSK RC 3 Reverse-Engineering Log

Chronological summary of the investigation into DJI Goggles 3 RC 3 frames from `/dev/slave_nrf52810_rx`, including commands run, pitfalls encountered, verification tricks, and architectural comparisons.

## 1. Framing & Checksum Baseline
- Target stream: binary captures from `/dev/slave_nrf52810_rx` structured in `0x1000`-byte slots with `0x96 0x14` (20-byte) RC frames.
- Checksum rule: `frame[3] == (sum(frame[4:20]) & 0xFF)`.
- **Lesson learned:** Captures routinely contain a small number of `len=0x14` frames with `chk_ok=False` (roughly 1–3 per ~500 slots). Hard assertions in decoders are unsafe; decoders should skip or flag mismatches via `--strict-chk` / `-s` and `--include-bad-chk` / `-b`.

## 2. Stick Channel Discovery (`find_bitpacked_axes.py`)
Ran axis scans across single-control captures:

```sh
python3 find_bitpacked_axes.py throttle.bin
python3 find_bitpacked_axes.py yaw.bin
python3 find_bitpacked_axes.py roll.bin
python3 find_bitpacked_axes.py pitch.bin
```

- `throttle.bin` (233 frames): `lsb w=11 bits[54:65]`, range `364..1496`, `net=1132`.
- `yaw.bin` (122 frames): `lsb w=11 bits[65:76]`, range `385..1674`, `net=0`.
- `pitch.bin` (187 frames): `lsb w=11 bits[43:54]`, range `387..1665`, `net=605`.
- `roll.bin` (207 frames): initial scanner ranked `msb w=11 bits[37:48]` ahead of LSB candidates due to overlapping non-maximum suppression and sweep edges.

## 3. Cross-Talk Matrix Verification (`verify_axes.py`)
Forced 4 contiguous 11-bit LSB-first windows across all four captures:

```sh
python3 verify_axes.py throttle.bin yaw.bin roll.bin pitch.bin
```

- `ch_a (32:43)` = Roll (`516..1544` in `roll.bin`, flat `1024` elsewhere)
- `ch_b (43:54)` = Pitch (`387..1665` in `pitch.bin`, minor `963..1024` in `roll.bin`)
- `ch_c (54:65)` = Throttle (`364..1496` in `throttle.bin`, flat `364` elsewhere)
- `ch_d (65:76)` = Yaw (`385..1674` in `yaw.bin`, tiny `1024..1035` nudge in `throttle.bin`)
- **Lesson learned:** Always validate candidate bitfields with a cross-capture matrix rather than trusting a single file's top-ranked scanner hit.

## 4. Switch Mapping (`analyze_frame.py -t`)
Checked switch captures:
- `3pos_flip_l.bin` (496 valid): `frame[19]` values `0x00`, `0x04`, `0x08` (`changing_bits=0b00001100` -> `(frame[19] & 0x0C) >> 2`).
- `3pos_flip_r.bin` (500 valid): `frame[18]` values `0x00`, `0x04`, `0x08`, `0x0c` with return-to-rest behavior (`frame[18] & 0x0C`).
- `l_shoulder.bin` (495 valid): `frame[19]` toggles `0x00` / `0x10` (`frame[19] & 0x10`).
- `r_shoulder_10x.bin` (502 valid): `frame[19]` toggles `0x00` / `0x01` (`frame[19] & 0x01`).

## 5. Wheel & Yaw Boundary Resolution
Initial wheel scans showed boundary bleed against Yaw:
- `data/wheel.bin`: `lsb w=10 bits[75:85]` (overlapping bit `75`).
- `data/wheel_yaw_crosstalk.bin`: `lsb w=13 bits[72:85]` (`span=7733`).

Bit-toggle maps (`verify_wheel_yaw_packing.py`) resolved the seam:
- `data/yaw.bin` toggles stopped at bit `75` (`f[13].3`).
- `data/wheel.bin` toggles started at bit `76` (`f[13].4`) and ended at bit `86` (`f[14].6`), with bits `78`–`79` quiet in that capture.
- Confirmed **Wheel** as 11-bit LSB-first at `76:87`.
- **Pitfall caught:** Quantile-based regime bucketing collapsed to `{0: 126}` when `q2 - q1 < 40`, making `bleed=0.000` uninformative on that run. Explicit regime splits or `(yaw, wheel)` pair inspection are needed for negative cross-talk proof.

## 6. Decoder Implementation & Patching Notes
- Built `decoder.py` (offline JSONL), `gfsk_rc_decode.c` (streaming `poll()` + non-blocking `read()` with binary or `-j` JSONL output), `read_rc.py`, and `reader.c`.
- Consolidated `rc_frame_out_t` into `rc_proto.h` (40 bytes with `_Static_assert`), aligning Python `struct` unpacking to `<QIIIII6B5x`.
- **Patching lesson:** Hand-edited unified diffs easily fail `git apply` on hunk counts, blank-line context, or trailing whitespace; verify with `git apply --check` and keep `rc_proto.h` as the single source of truth for C struct layout.

## 7. External Comparison (`skermiebrotech_btcontroller`)
- Reviewed `gfsk.c`, `gfsk.h`, `att.c`, `att.h`, `contract.json`, `tg_skermiebrotech_btcontroller_contract.h`, and `DJI-CONTROLLER.md`.
- Confirmed architectural advantage of direct char-device decoding over `strace`-based `sendto` scraping (no ~199 Hz -> ~20 Hz slowdown, no text-escape parsing).
- Noted useful downstream leads (`dji_gfsk_agent` forwarding to DUSS `0x1c` / `0x0e03`, nominal `364..1684` bounds, candidate dial/arm multiplexing) while keeping unvalidated aircraft switch claims separate.