# GFSK RC 3 Reverse-Engineering Log

## Hardware & Char-Device Tap Findings (`dji_gfsk_agent`)
- **Active consumer & open modes:** PID 998 holds both `/dev/master_nrf52810_rx` (fd `4`) and `/dev/slave_nrf52810_rx` (fd `5`) open with `flags: 0404002` (`O_RDWR | O_NONBLOCK | O_LARGEFILE`, `pos: 0`), paired with `eventpoll`/`eventfd` loops and sockets (`12633`, `13517`, `13520`, `13521`), plus write-only blackbox log `/blackbox/flight0685/gls_gfsk/GFSK-0685-01.log` (fd `16`, does not contain the required payload details).
- **Asymmetric driver & bus bindings:**
  - `/dev/master_nrf52810_rx` (`157:0`) → `dji,wl-nrf52810-master` on SPI master `f802b000.spi` (`spi1` / `spi1.0`).
  - `/dev/slave_nrf52810_rx` (`156:0`) → `dji,wl-mic-rx-slave` on SPI slave `f8048000.spi_slave` (under `f8100000.apb`).
- **Tapping constraints:** Concurrent direct `read()` calls remain unsafe/starvation-prone, and kernel taps (`bpftrace`/kprobes/tracepoints) are unavailable on this build. Because the transports are SPI master/slave rather than USB or HCI, there is no software bus sniffer like `usbmon`; out-of-band capture requires physical SPI pin probing (logic analyzer on `spi1.0` / `spi_slave`), brief bounded `strace` bursts on fds `4`/`5`, or inspecting PID 998's socket IPC (`12633`, `13517`, `13520`, `13521`) for downstream frames.

## Finding the Bare Character Device via `/proc/<pid>/fd`

Attaching `strace` to the GFSK forwarding process `dji_gfsk_agent` was a useful initial signal, but in practice it was too noisy to stay on: `sendto()`/syscall dumps, interleaved chatter, and `ptrace` overhead obscured which descriptor actually carried the receiver stream. Checking `/proc/<pid>/fd` directly gave a clean, instantaneous inventory of open handles and their backing device nodes without perturbing the stream.

```
tg:/proc/993/fd # ls -la
total 0
dr-x------ 2 root root  0 2026-12-08 15:12 .
dr-xr-xr-x 9 root root  0 2026-12-08 15:12 ..
lrwx------ 1 root root 64 2026-12-08 15:20 0 -> /dev/null
lrwx------ 1 root root 64 2026-12-08 15:20 1 -> /dev/null
lrwx------ 1 root root 64 2026-12-08 15:20 10 -> anon_inode:[eventpoll]
lrwx------ 1 root root 64 2026-12-08 15:20 11 -> anon_inode:[eventfd]
lrwx------ 1 root root 64 2026-12-08 15:20 12 -> anon_inode:[eventpoll]
lrwx------ 1 root root 64 2026-12-08 15:20 13 -> socket:[11186]
lrwx------ 1 root root 64 2026-12-08 15:20 14 -> socket:[11187]
lrwx------ 1 root root 64 2026-12-08 15:20 15 -> socket:[11188]
l-wx------ 1 root root 64 2026-12-08 15:20 16 -> /blackbox/flight0684/gls_gfsk/GFSK-0684-01.log
lrwx------ 1 root root 64 2026-12-08 15:20 2 -> /dev/null
lrwx------ 1 root root 64 2026-12-08 15:20 3 -> socket:[11723]
lrwx------ 1 root root 64 2026-12-08 15:20 4 -> /dev/master_nrf52810_rx
lrwx------ 1 root root 64 2026-12-08 15:20 5 -> /dev/slave_nrf52810_rx
lrwx------ 1 root root 64 2026-12-08 15:20 6 -> anon_inode:[eventpoll]
lrwx------ 1 root root 64 2026-12-08 15:20 7 -> anon_inode:[eventpoll]
lrwx------ 1 root root 64 2026-12-08 15:20 8 -> anon_inode:[eventfd]
lrwx------ 1 root root 64 2026-12-08 15:20 9 -> anon_inode:[eventfd]
```

From that symlink mapping, you can pivot straight from process-level tracing to reading `/dev/slave_nrf52810_rx` as a bare character device—capturing `0x1000`-byte slots and `0x96 0x14` frames directly instead of scraping syscall logs.

## Determining the 4096-Byte (`0x1000`) Slot Cadence

Raw `xxd` dumps of `/dev/slave_nrf52810_rx` made the slot geometry obvious once zero-filled runs were stripped out: each populated record appeared at a repeating `0x1000`-byte stride rather than back-to-back as a tight 20-byte stream.

* **What `xxd` showed:** Filtering out all-zero lines left small active islands—most notably the `0x96 0x14` frame sitting at offset `0x20` inside each block—separated by long stretches of padding.


* **Why the stride locked onto `4096` bytes:** Comparing the starting addresses of consecutive non-zero blocks across captures yielded a constant `0x1000` (`4096`-byte) delta, matching a page/slot-sized driver buffer rather than a variable-length packet stream.


* **How it shaped the parsers:** Both `decoder.py` (`SLOT_SIZE = 0x1000`, `FRAME_OFFSET = 0x20`) and `gfsk_rc_decode.c` (`SLOT_SIZE 4096u`, `BUF_CAP (SLOT_SIZE * 4u)`) adopted that block size for capture slicing, while still scanning for `0x96 0x14` so shifted or partial reads would not silently desynchronize.

```
$ cat /dev/slave_nrf52810_rx | xxd | grep -v '0000 0000 0000 0000 0000 0000 0000 0000
00155020: 9614 00e1 0002 0000 0004 205b 0008 4000 .......... [..@.
00155030: 0c00 0c00 0000 0000 0000 0000 0000 0000 ................
00156020: 9614 00e1 0002 0000 0004 205b 0008 4000 .......... [..@.
00156030: 0c00 0c00 69a8 654c 1400 0973 796e 6320 ....i.eL...sync
00156040: 7469 6d65 206c 6f63 616c 3a31 3731 3831 time local:17181
00156050: 3939 3531 2020 7373 666e 3a30 0000 0000 9951 ssfn:0....
00157020: 9614 00e1 0002 0000 0004 205b 0008 4000 .......... [..@.
00157030: 0c00 0c00 69a4 655a 1400 0b73 796e 6320 ....i.eZ...sync
00157040: 7469 6d65 206e 6f74 2072 6563 7620 692f time not recv i/
00157050: 6f20 7379 6e63 3a30 0000 0000 0000 0000 o sync:0........
00158020: 9614 00e1 0002 0000 0004 205b 0008 4000 .......... [..@.
00158030: 0c00 0c00 0000 0000 0000 0000 0000 0000 ................
00159020: 9614 00e1 0002 0000 0004 205b 0008 4000 .......... [..@.
00159030: 0c00 0c00 0000 0000 0000 0000 0000 0000 ................
0015a020: 9614 00e1 0002 0000 0004 205b 0008 4000 .......... [..@.
00115020: 9614 00e9 0002 0000 0004 205b 0008 4000 .......... [..@.
00115030: 0c00 0c08 0000 0000 0000 0000 0000 0000 ................
00116020: 9614 00e9 0002 0000 0004 205b 0008 4000 .......... [..@.
00116030: 0c00 0c08 0000 0000 0000 0000 0000 0000 ................
00117020: 9614 00e9 0002 0000 0004 205b 0008 4000 .......... [..@.
00117030: 0c00 0c08 0000 0000 0000 0000 0000 0000 ................
00118020: 9614 00e9 0002 0000 0004 205b 0008 4000 .......... [..@.
00118030: 0c00 0c08 69b1 65df 0200 0800 0123 7f02 ....i.e......#..
00118040: 7700 7700 01a6 0903 0000 0000 004a 0028 w.w..........J.(
00118050: 4800 2746 0028 4400 0042 0000 4000 003e H.'F.(D..B..@..>
00118060: 0000 3c00 0000 0000 0000 0000 0000 0000 ..<.............
00119020: 9614 00e9 0002 0000 0004 205b 0008 4000 .......... [..@.
```

### Caveat for Future Captures

Treat `0x1000` as a **transport/capture cadence**, not a guarantee that every firmware build or driver state keeps `0x96 0x14` pinned to `+0x20`. Keep SOF/length resynchronization (`0x96 0x14`) and checksum checks enabled when validating new captures.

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
- Confirmed architectural advantage of direct char-device decoding over `strace`-based `sendto` scraping (no ~199 Hz to ~20 Hz slowdown, no text-escape parsing).
- Noted useful downstream leads (`dji_gfsk_agent` forwarding to DUSS `0x1c` / `0x0e03`, nominal `364..1684` bounds, candidate dial/arm multiplexing) while keeping unvalidated aircraft switch claims separate.
- Flagged concurrent char-device reads as unsafe/starvation-prone while `dji_gfsk_agent` continuously consumes the node: competing `read()` calls can steal/split frames, contend on exclusive open/driver state, or starve `dji_gfsk_agent`; prefer passive/non-consuming taps (`bpftrace`/tracepoints, `strace` only for short diagnostics) or consuming from `dji_gfsk_agent`'s downstream output/IPC instead of a second direct reader.

## Upstream Mailbox Capture & `ptrace` Tap (`dji_gfsk_agent` / `@/duss/mb/0xe03`)
- **Mailbox topology:** `/proc/net/unix` confirmed a live `AF_UNIX` `SOCK_DGRAM` bus in the shared network namespace (`net:[4026531890]`), including `@/duss/mb/0xe03` (inode `13517`, held by PID 998 as fd `13`), `@/duss/mb/0xe04`, `@/duss/mb/0xe07`, `@/duss/mb/0x1c00`–`0x1c07`, and `@/duss/wlm_fmsg_forward`. All entries showed `RefCnt 00000002`, with no standalone DUSS router binary visible in `ps -A` (likely linked into `dji_wlm`, `dji_sys`, `dji_sdrs_agent`, or `dji_gfsk_agent`).
- **Why direct subscription/draining was ruled out:** Abstract Unix `SOCK_DGRAM` endpoints do not support passive multi-subscriber mirroring (`bind()` collides with `EADDRINUSE`, and `recvfrom()` steals/starves the active consumer).
- **Userspace `ptrace` tracer (`duss_ptrace_tap.c`):** Built a non-modifying `aarch64` C tracer that dynamically resolves `dji_gfsk_agent` via `/proc/<pid>/comm` or `cmdline` and maps `@/duss/mb/0xe03` → inode → `/proc/<pid>/fd`. Uses `PTRACE_SEIZE` + `PTRACE_O_TRACESYSGOOD`, bulk `process_vm_readv()` reads (with `PTRACE_PEEKDATA` fallback), DUSS `0x55` frame scanning, and pacing/jitter telemetry (min/avg/p99/max `dt`, Welford `jitter_sd`, and `vm_readv` latency).
- **CI & Bionic build fixes:**
  - Replaced the unresolvable `android-actions/setup-ndk` action in `.github/workflows/build-duss-ptrace-tap.yml` with NDK `r27c` download/extract + `actions/cache@v4` (API 29 `aarch64-linux-android-clang`, `-pie`).
  - Removed the invalid `${{ runner.tool_cache }}` expression in favor of a workspace-relative `NDK_DIR` (`android-ndk-r27c`).
  - Fixed the `NT_PRSTATUS` compile failure by adding `#include <elf.h>` (with a fallback guard) in `duss_ptrace_tap.c`.
- **Open risks & next validation:** `PTRACE_SYSCALL` still incurs two stops per traced syscall across the tracee, so 100 Hz pacing/jitter must be bench-verified against bursty `epoll_wait`/`read`/`eventfd` loops; `sendmsg`/`writev` scatter-gather copies and full `/proc/<pid>/task` thread seeding remain future extensions.
