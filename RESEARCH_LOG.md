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
- Checksum rule (**corrected, see "Direct `read()` Tap" below**): `frame[3] == (sum(frame[5:20]) & 0xFF)`. `frame[4]` is *not* covered. The original baseline rule below, `sum(frame[4:20])`, was superseded by commit `37d6ca0`.
- Original (superseded) baseline: `frame[3] == (sum(frame[4:20]) & 0xFF)`.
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
- **Open risks & next validation:** `PTRACE_SYSCALL` still incurs two stops per traced syscall across the tracee, so 100 Hz pacing/jitter must be bench-verified against bursty `epoll_wait`/`read`/`eventfd` loops; `sendmsg`/`writev` scatter-gather copies and full `/proc/<pid>/task` thread seeding remain future extensions. (Update: the mailbox path never reached that rate; see the next section.)

## DUSS Mailbox Direct Reads (`MODE_DUSS_SEND`) and the ~20 Hz Ceiling

### What the DUSS path is
The first collector mode (`MODE_DUSS_SEND`, the original `duss_ptrace_tap`) does not read the radio. It traces `dji_gfsk_agent`'s outbound `sendto`-style syscalls on the DUSS mailbox socket and decodes the RC datagram it hands to the mailbox bus. Constants from `duss_tap.h`:
- **Datagram:** 37 bytes (`DUSS_UPLINK_LEN`), described in the header as the `dji_gfsk_agent` → `dji_sys` RC uplink (mailbox `0x1c01`).
- **Header checks used for acceptance:** bytes `0..3` = `21 12 ad de`, `buf[6] == 0x00`, `buf[7] == 0x1c` (RC class), `buf[8..9] == 03 0e` (sender). Frames starting with `0x55` (V1) and any other class or sender are counted as `non_rc_datagrams` and rejected (covered by unit tests).
- **Sequence:** `buf[12]` is an 8-bit sequence counter; the stats code tracks gaps with wraparound handling (254→255→0→1 is not a gap).
- **Sticks and wheel:** 11-bit LSB-first at datagram bit offsets 200 (roll), 211 (pitch), 222 (throttle), 233 (yaw), 244 (wheel). Switches: `sw2 = buf[34]`, `sw1 = buf[36] & 0x0c`.

### Approaches tried on the mailbox, and why each stopped
- **Direct subscription or draining of `@/duss/mb/0xe03`:** ruled out. Abstract `SOCK_DGRAM` endpoints cannot be passively mirrored (`bind()` returns `EADDRINUSE`; a second `recvfrom()` steals datagrams from the real consumer).
- **`strace` on `dji_gfsk_agent`:** too noisy and slow (see section 7: roughly 199 Hz without it, about 20 Hz under it).
- **Userspace `ptrace` tap on the mailbox send path (`duss_ptrace_tap.c`, later `duss_ptrace_collector` `MODE_DUSS_SEND`):** works as a non-consuming tap with jitter, sequence-gap and copy-latency telemetry, and the unit tests above validate the decoder. It captures what the agent actually sends.

### The 20 Hz limitation
- **Finding:** RC messages on the DUSS mailbox are limited to about **20 Hz in all conditions tested**, regardless of how the tap is attached or how the sticks are moved. The NRF slave stream that feeds the agent runs at about **199 Hz**, roughly 10x faster.
- **Consequence for the tap design:** a mailbox tap cannot recover the missing samples, because the lower rate is a property of what the agent emits, not of the tracer. Roughly 50 ms between samples is too coarse and too jittery for game-style input, so the earlier 100 Hz pacing goal for the mailbox path was not reachable.
- **Hypothesis (unverified):** `dji_gfsk_agent` decimates or batches the ~199 Hz NRF input before forwarding to DUSS. Not confirmed; the agent binary was not disassembled and no per-run capture of this decimation is stored in the repo.
- **Evidence gap:** the 20 Hz figure comes from interactive observation during the investigation. Raw capture files and exact commands for it are not recorded here, so add a reference capture and the tap's own `stats_print` output (interval rate, min/max `dt`) when it is re-measured.

### Decision
Because of the 20 Hz ceiling on the mailbox, the investigation moved to tracing the agent's own `read()` of `/dev/slave_nrf52810_rx` (fd 5) with `ptrace`, implemented in C inside the same collector (`MODE_NRF_READ`, `--read-nrf`). That path sees every frame the agent reads (about 199 Hz) without competing for the device. The mailbox mode is kept as a cross-check and for sequence-gap analysis, since the NRF frames carry no sequence counter (the collector synthesizes one from the frame count).

## Direct `read()` Tap of `/dev/slave_nrf52810_rx` via `ptrace` (`duss_ptrace_collector --read-nrf`)

### Motivation and hypotheses
- **Why this path:** the DUSS mailbox is capped at about 20 Hz (previous section), so the only way to see the full ~199 Hz input without disturbing the agent is to observe its reads of the NRF slave device.
- **H1 – A passive `ptrace` tap can observe NRF frames without consuming them.** Sections 6–7 ruled out a second direct reader (steals/splits frames, starves `dji_gfsk_agent`) and `strace` (about 199 Hz drops to about 20 Hz). Tracing the *consumer's own* `read()` syscalls and copying the returned buffer from its address space avoids both. Status: supported by the live test below; the tap does not issue its own reads on the device.
- **H2 – Per-stop overhead is small enough not to disturb a ~200 Hz stream.** Status: measured average stop time about 33 µs; worst-case/p99 under load not recorded in this log.
- **H3 – Only some threads in `dji_gfsk_agent` ever read fd 5, so the others can be detached after a warm-up.** Implemented as `prune_idle_threads()` (detach threads that never issued `read()` on the target fd once at least one sender thread is known). Status: implemented; long-run behavior if the reader thread changes is untested.
- **H4 – The raw `read()` buffer layout differs from the `0x1000`-slot `cat | xxd` view.** Status: confirmed (below).
- **H5 – The checksum excludes `frame[4]`.** Status: confirmed by live decoding (below).

### What was built (`duss_ptrace_collector/`)
Original single-file `duss_ptrace_tap.c` was split into modules: `main.c`, `ptrace_core.c`, `duss_decode.c`, `out_ring.c`, `stats.c`, `proc_lookup.c`, `duss_tap.h`, and `tests/test_duss_tap.c`. Mechanisms carried by the collector:
- **Target discovery:** `find_pid_by_name()` matches `/proc/<pid>/comm`, falling back to the `/proc/<pid>/cmdline` basename (`comm` is truncated to 15 characters). The NRF fd is found by `readlink` over `/proc/<pid>/fd` for `/dev/slave_nrf52810_rx` (fd `5` on the observed device); the DUSS mailbox is found via `/proc/net/unix` inode lookup.
- **Attach/seize:** `PTRACE_SEIZE` with `PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACECLONE` for every entry in `/proc/<pid>/task`, then `PTRACE_INTERRUPT`; new clones are picked up through `PTRACE_EVENT_CLONE`.
- **Syscall direction:** `PTRACE_GET_SYSCALL_INFO` (entry vs exit) with a toggle-based fallback when unsupported, so threads that were mid-syscall at seize time do not desynchronize.
- **Capture:** at syscall entry record `x8 == __NR_read`, `x0 == target fd`, buffer pointer `x1`, length `x2`; at exit, if the return value is positive, copy `min(ret, len, 64)` bytes with `process_vm_readv()` and fall back to `PTRACE_PEEKDATA` word reads. Scatter-gather payloads (`sendmsg`/`writev`) are handled by `read_tracee_iov_payload()` with an iov-count cap.
- **Tracee latency:** the tracee is resumed with `PTRACE_SYSCALL` before decoding, stats, or ring pushes, so decoding never extends the stop.
- **Thread table:** fixed-size table (`MAX_TIDS`) with detached-slot reuse, so thread churn in the tracee does not exhaust it.
- **Detach/recovery:** `detach_single_tid()` retries up to three rounds (`PTRACE_INTERRUPT`, then up to 50 × 2 ms `waitpid(WNOHANG)`), forwards a pending non-trap signal on detach, and treats `ESRCH`/`ECHILD` as already gone. `detach_all_threads()` runs on shutdown.
- **Output path:** a bounded ring (`out_ring.c`) with non-blocking push and a drop counter, drained by a separate writer thread, so slow stdout never blocks the tracer. Unit test: the ring holds exactly `OUT_RING_CAP - 1` entries and counts overflow drops.
- **Stats:** `stats.c` tracks message count, `non_rc_datagrams`, `uint8_t` sequence-gap detection with wraparound (no false gap across 254→255→0→1), min/max inter-arrival `dt`, and jitter.

### Findings
- **Read geometry:** the frame returned to `dji_gfsk_agent` in the traced `read()` is a 1031-byte read whose `0x96 0x14` frame sits at **offset 0**, not at `+0x20` as in the raw `cat | xxd` slot view. The decoder therefore tries offset `0`, then `+0x20`, then scans for `0x96 0x14`.
- **Checksum correction:** the valid rule is `frame[3] == sum(frame[5..19]) & 0xFF`. `frame[4]` is excluded. Fix landed in commit `37d6ca0` (supersedes the `frame[4:20]` rule in section 1).
- **Live result after the fix (5-second run on device):** about **199 Hz**, **995 valid frames**, `other=3` (non-matching reads), `drop_out=0`, average ptrace stop about **33 µs**.
- **Rate comparison:** about 199 Hz via the NRF read tap vs about 20 Hz on the DUSS mailbox and under `strace` (section 7).
- **Decoded fields:** five 11-bit LSB-first channels at payload bit offsets 32 (roll), 43 (pitch), 54 (throttle), 65 (yaw), 76 (wheel); raw switch bytes `frame[18]` and `frame[19]`; nominal stick range `364..1684`, center `1024`.

### Tests and experiments run
- **Host unit tests (`test_duss_tap.c`):** DUSS rejection (short datagram, `0x55` V1 frame, wrong class, wrong sender), DUSS decode and ring capture, alternating `0`/`2047` and inverse patterns to prove zero bit-bleed between channels, NRF decode plus bad-checksum rejection, sequence-gap/wraparound/jitter stats, ring overflow, and `/proc` lookup for missing targets.
- **Live on-device run** with `--read-nrf` (results above).
- **Verification gap:** no independent on-device safety guarantee for tracing `dji_gfsk_agent` was established. Overhead was measured only for one 5-second run.

## Embeddable `rc3_input` Module (C/header) and Driver

### Goal
A small C library for host applications (for example, a Doom port) to poll the latest RC3 state without running the standalone collector. Files: `rc3_input/rc3_input.h/.c` (API, background reader thread, pure decoder), `rc3_input/rc3_proto_map.h` (state → `rc_frame_out_t` and JSONL), `rc3_input/rc3_driver.c` (CLI), `rc3_input/tests/`.

### API
`rc3_start(cfg)`, `rc3_poll(h, &state)` (non-blocking, returns true when `frame_count` advanced), `rc3_stop(h)`, plus pure `rc3_decode_nrf_frame()` and `rc3_norm_signed()` / `rc3_norm_unit()`. `rc3_state_t` also carries `bad_frames`, `last_stop_ns`, `max_stop_ns`, `attached_tids`.

### Iteration history and lessons
1. **First version (commit `1271364`) rebuilt the tracer from scratch** and silently dropped hardening that the collector already had. Review found: `waitpid(WNOHANG)` plus a 0.5 ms `nanosleep` (adds up to 500 µs of idle delay per wake-up), no `PTRACE_GET_SYSCALL_INFO`, no `PTRACE_PEEKDATA` fallback, `comm`-only process lookup, no slot reuse in the thread table, no retry if the agent restarts, and no telemetry. **Lesson:** port from the existing implementation instead of rewriting.
2. **Hardening (commit `6debb15`):** blocking `waitpid(-1, __WALL)` woken by `pthread_kill(SIGUSR1)` on `rc3_stop()`; `PTRACE_GET_SYSCALL_INFO`; `PEEKDATA` fallback; `cmdline` fallback; slot reuse; `auto_retry` loop that re-discovers the process; telemetry fields; tracee resumed before decode/lock.
3. **Tests and CI (commit `2e1cdba`):** expanded `test_rc3_input.c` to 30 checks (NULL/short/no-SOF rejection, resync at arbitrary offset, `0`/`2047` bit-bleed patterns, normalization clamping, host lifecycle) and added `.github/workflows/ci-tests-and-coverage.yml` (push, pull_request, workflow_dispatch).
4. **CI failure on first run:** `rc3_driver.c` used `rc_frame_out_t` member names that do not exist (`t_ns`, `sw_r3`, `sw_rsh`, `sw_l3`, `sw_lsh`). The struct in `rc_proto.h` has `seq`, 32-bit `roll/pitch/throttle/yaw/wheel`, `r_3pos_raw`, `r_shoulder`, `l_3pos`, `l_shoulder`, `chk_ok`, `reserved[6]` (40 bytes). **Lesson:** read the shared header before writing code against it, and build every target locally, not just the unit tests.
5. **Fix (commit `6b9af49`):** `rc3_proto_map.h` maps state to the real struct with the same switch decoding as `gfsk_rc_decode.c` (`r_3pos_raw = sw2 & 0x0c`, `l_3pos = (sw1 & 0x0c) >> 2`, shoulders normalized to 0/1); driver rewritten on top of it; new `test_rc3_proto_map.c` (12 checks, including exact JSON match); CI now also pipes a synthetic 40-byte record into the repo's real `reader.c`.

### Test results (host)
- `test_rc3_input`: 30 passed, 0 failed. `gcov` on x86 host: 96.00% of 75 lines executed, 100% of branches executed, 74.14% of branches taken at least once.
- `test_rc3_proto_map`: 12 passed, 0 failed.
- **Coverage caveat:** the `ptrace` worker is compiled only under `__aarch64__`, so the host coverage figure excludes it. The tracing path itself has no automated test; it is exercised only on-device.

### CI matrix
Runs on every push and PR: `duss_ptrace_collector` unit tests with `gcov`, `rc3_input` tests with `gcov` (`-Werror`), `rc3_proto_map` tests, host builds of `rc3_driver`, `gfsk_rc_decode`, and `reader`, a reader pipeline check, then an aarch64 Android (NDK `r27c`, API 29) cross-build of `rc3_driver` with artifact upload. Coverage and test results are written to the job summary.

### Open issues and risks (not yet resolved)
- **Tracer exclusivity:** a thread can have only one tracer. The standalone collector and an embedded `rc3_input` cannot trace the same `dji_gfsk_agent` threads at the same time (`PTRACE_SEIZE` fails). Not yet tested on device.
- **Permissions:** an embedding app needs `CAP_SYS_PTRACE`/root and a permissive `ptrace_scope`/SELinux policy; behavior under restrictions is untested.
- **`waitpid(-1)` in a library is invasive:** it can consume exit/stop statuses of unrelated children of the host process. A per-tid `waitpid`, or running the tracer in a helper process, should be evaluated before embedding in an app that spawns children.
- **Process-wide signal handler:** `rc3_start()` installs a `SIGUSR1` handler to wake the worker; this can conflict with host-app signal use.
- **Safety/performance claims:** the 33 µs average stop and 199 Hz result come from a single 5-second run on one device; long soak, worst-case latency, and effect on `dji_gfsk_agent` timing are unmeasured.
- **Checksum consistency:** confirm that every decoder in the repo (`gfsk_rc_decode.c` `calc_checksum`, `decoder.py`, test helpers) uses the `frame[5..19]` rule or is intentionally different for file-based captures.

### Process notes
- Repository reads through the connector can return an older ref; pass an explicit commit `sha` when checking recently pushed files.
- Write approvals are bound to exact arguments, so the approved file set must match the intended change.

non-channel other0 record in the NRF stream
Paste these sections into RESEARCH_LOG.md (they follow the existing heading style). Everything below is either (a) measured, with the capture it came from named, (b) implemented, with the file/function/test that proves it, or (c) explicitly marked unverified. Commit hashes refer to Riebart/dji-fpv-rc-3 main.

The Doom input-jump bug: a second record type shares the 0x96 0x14 envelope
Symptom
While playing Doom through rc3_input, the input intermittently jumped: random weapon switches and brief backwards/left movement, roughly once per second. The watcher built for this (commits 3ed4f07, 0e2001b, bc221a5, CLI flags --anomaly* in duss_ptrace_collector/main.c, logic in anomaly.c/.h, tests in tests/test_anomaly.c) flags frames where roll, pitch and wheel jump together and prints checksum, invariant-byte and reject context.

Root cause (confirmed)
About once per second the NRF read buffer contains a checksum-valid 0x96 0x14 frame that is not a stick sample. Decoding it with the stick bit layout gives roll = 145, throttle/yaw/wheel = 0 and a pitch that depends on byte 10. Because the checksum rule sum(f[5..19]) & 0xFF == f[3] accepts it, checksum validation cannot reject it, so every decoder that only checked SOF + checksum delivered it as channel data. The record takes the place of exactly one stick sample, so the stream looks like ~199 Hz with a 10 ms gap and one garbage sample.

Evidence chain
6.37 s capture (first observation, idle sticks): seven checksum-valid anomalous records, exactly every 200 reads (about 1 Hz) amid ~199 Hz reads. Common signature f[4]=02, f[7]=01, f[16]=1c, f[17]=ee; normal idle frames had f[4]=00, f[7]=00, f[16]=0c, f[17]=00.

120 s capture with sticks, wheel, switches and buttons moving the whole time (./duss_ptrace_tap --read-nrf --raw-dump 1031 --duration 120, analysed with rc3_raw_analyze.py; outputs report.md, spec.json, other_frames.csv, nosof_reads.csv, stored locally in dev/analysis_120s/). Re-run: python3 rc3_raw_analyze.py nrf.raw --out-dir analysis/. Raw dump record format: u64 t_ns | u32 ret_len | u32 copy_len | data. The analyzer script itself is not in the repo unless it has been committed separately; check before relying on it.

Measurements from the 120 s capture
Quantity	Value
Raw reads	23,976 over 119.99 s (199.8 reads/s), every read() returned 1031 bytes
Reads with an accepted frame (SOF + sum(f[5..19]))	23,727
Accepted frame offset in the buffer	0x20 in all 23,727 (see discrepancy note below)
Bad-checksum reads	0
No-SOF reads	249 (231 entirely zero; the other 18 have a zero first 32 bytes and data later in the buffer, no 96 14)
Reads with extra valid frames elsewhere in the buffer	0
Stick records	23,609 (196.8/s)
other0 records	118 (0.983/s), period mean 1.0115 s (min 1.0008, max 1.0610), 201 reads (min 200, max 212)
Unknown record types	0
Accepted-frame spacing	median 5.005 ms, p99 5.607 ms, max 23.1 ms; 161 spacings above 1.8x the median
other0 effect on stick spacing	previous-to-next stick gap median 10.01 ms (replaces one sample)
Unique stick samples	95.4% of consecutive stick frames differ in channel bytes (187.7 unique/s)
Stick record layout (verified in this capture)
96 14 00 [chk] [f4] 02 00 00 | channels f[8..14] | 00 0c 00 [f18] [f19]

f[0..2] const 96 14 00; f[3] checksum; f[5]=02, f[6]=00, f[7]=00, f[15]=00, f[16]=0c, f[17]=00 constant.

f[4] takes values 0..5: {0:125, 1:3495, 2:10753, 3:7950, 4:1261, 5:25}. It is not covered by the checksum. Meaning unknown. It is not "0 idle / 1 moving" (an earlier guess); do not use it to separate record types, because the value 2 also appears on other0.

Channels, 11-bit LSB-first at payload (frame[4..19]) bit offsets roll 32, pitch 43, throttle 54, yaw 65, wheel 76. Observed ranges: all five channels 364..1684, none outside 344..1704 (means: roll 1084, pitch 1035, throttle 873, yaw 1048, wheel 1067).

f[18] values {00:9, 04:23, 08:14, 0c:23563}; f[19] takes 11 distinct values 0x00..0x28. These were not re-mapped to individual switches in this capture (the earlier switch mapping in section 4 stands).

other0 record layout (verified)
96 14 00 [chk] 02 02 00 01 91 90 [b10] 00 00 00 00 00 1c ee 2a 00

Constant bytes: f[4]=02, f[5]=02, f[6]=00, f[7]=01, f[8]=91, f[9]=90, f[11..15]=00, f[16]=1c, f[17]=ee, f[18]=2a, f[19]=00.

Only f[10] varies: 57 distinct values in 1..63, bit mask 0x3f (6 bits).

f[10] is not a counter. Deltas are irregular (+43, -70, 0 four times; sd 27.5), looks measurement-like. First values: 18, 62, 43, 23, 3, 47, 27, 8, 52, 32, 12, 57, 37, 17, 27, 7. An earlier hypothesis (6-bit counter stepping about -20) came from a 10 s capture and is refuted by the 120 s data. Meaning unknown.

Checksum: valid under sum(f[5..19]) for 118/118; valid under sum(f[4..19]) for 0/118 (because f[4]=2).

Decoded as sticks: 0/118 land in 344..1704. First one: roll 145 (= f[8] | (f[9]&7)<<8), pitch 594, throttle 0, yaw 0, wheel 0.

Separating bytes: f[7], f[16] and f[17] each separate stick from other0 on their own (stick 00, 0c, 00; other0 01, 1c, ee). f[4] does not.

Unrelated: ASCII trailers (sync time ..., poll:# io:# ..., upgrade:>spi:#...) appear in 38/23,609 stick reads and 1/118 other0 reads. No correlation with other0.

Rule comparison on the 120 s capture (from spec.json)
Rule	Stick kept	Stick lost	other0 wrongly kept	other0 rejected
checksum only	23,609	0	118	0
all 5 axes in 344..1704	23,609	0	0	118
exact signature (bytes 0,1,2,4,5,6,7,15,16,17, all stick variants)	23,609	0	0	118
byte 7 alone in stick set	23,609	0	0	118
Discrepancies and caveats to keep in mind
Frame offset: the earlier log entry (live tap, 5 s) says the frame sits at offset 0 of the traced read() buffer; the 120 s raw dump shows offset 0x20 for all 23,727 accepted frames. The reason is unexplained (different run state or build?). All decoders try offset 0, then 0x20, then scan for 96 14, so both work. A future agent should re-check which one a given capture shows before assuming.

Only two record types were seen in about 2 minutes of use. That does not prove none exist (for example during link loss, binding, or other controller modes). The unknown-record path exists so such frames are counted and logged rather than decoded.

Gaps: the 161 spacings above 1.8x median (up to 23 ms) are not caused by other0 (that gap is 10 ms). Runs of consecutive all-zero reads in nosof_reads.csv (for example records 3210-3212) are consistent with them, but the link was not proven.

Idle vs active: the 10 s capture had f[4]=0; the 120 s capture is the only one with active controls.

Switch and button coverage in the 120 s capture was not audited control by control.

Implementation: classification rules and where they live
Rules (all implementations must agree)
Locate the frame: offset 0, then 0x20, then scan for 96 14. No frame -> reject (counted as no-SOF).

Checksum: sum(f[5..19]) & 0xFF == f[3]. Failure -> reject (counted as bad checksum).

If f[4]==0x02 && f[7]==0x01 && f[16]==0x1c && f[17]==0xee -> other0. Never decoded as channels, never given to consumers of channel data, never fed to the anomaly watcher.

Else if any of roll, pitch, throttle, yaw, wheel is outside 344..1704 -> unknown: same treatment as other0.

Else -> stick. Deliver channels and switch bytes (f[18], f[19]).

Consumers hold the last stick values when a non-stick or rejected record arrives (never treat it as a zero/centre sample).

Constants: other0 signature bytes 0x02, 0x01, 0x1c, 0xee; range margin = valid 364..1684 plus/minus 20.

Where each rule is implemented
Component	File / symbol	Behaviour
Collector classifier	duss_ptrace_collector/duss_decode.c: nrf_classify_frame(); constants NRF_OTHER0_B4/B7/B16/B17, NRF_STICK_MIN/MAX, NRF_STICK_B4_MAX in duss_tap.h	Rules 3-5, all five axes range-checked (wheel added in dcb2d3c)
Collector flow	parse_nrf_read_buffer()	Rules 1-2, then classify. Stick: counts, feeds anomaly watcher, emits stick JSON line. Other0/unknown: counted (stats.other_records, stats.unknown_records), not given to the watcher, emitted as a separate record
Stick-signature counter	nrf_stick_signature_ok(); stats.stick_variants	Counter only: f[4]<=5, f[5]=02, f[6]=00, f[7]=00, f[15]=00, f[16]=0c, f[17]=00. A stick frame that fails it is still delivered but counted (stick_variant in the bench line). f[4] limit was 1 until dcb2d3c (which wrongly flagged about 85% of frames)
Collector output	out_ring.c: format_frame_json()	Stick line unchanged. Other: {"type":"other","kind":0,"t_ns":N,"b10":N,"raw":"<20 bytes hex>"}. Unknown: {"type":"unknown","t_ns":N,"raw":"..."}. Unknown output is rate-limited: first 32, then every 100th (all are counted). Other0 is always emitted
Collector stats line	stats.c: stats_print()	Ends with rec other0=N unknown=N stick_variant=N
rc3_input shared classifier	rc3_input/rc3_nrf_frame.h: rc3_nrf_checksum_ok(), rc3_nrf_is_other0(), rc3_nrf_classify(), enum rc3_rec_t (NONE, STICK, OTHER, UNKNOWN)	Rules 2-5 in one header-only definition. Constants RC3_NRF_OTHER0_*, RC3_NRF_AXIS_MIN/MAX (344/1704). Header comment says to keep these in sync with the collector
rc3_input decode	rc3_input.c: rc3_decode_nrf_record(), rc3_decode_nrf_frame()	rc3_decode_nrf_frame() returns true only for stick records; for every other result *out is left untouched
rc3_input state	rc3_input.c: rc3_state_apply() (called by the ptrace worker)	Stick: update channels, t_ns, frame_count. Other/unknown/none: only other_frames / unknown_frames / bad_frames counters change. So rc3_poll() never reports a fresh frame for a non-stick record and the last good values are held
rc3_input consumers	rc3_driver.c, rc3_proto_map.h	Output only on fresh rc3_poll(); prints rc3_driver: frames= bad= other0= unknown= to stderr on exit
Stream decoder	gfsk_rc_decode.c (includes rc3_input/rc3_nrf_frame.h)	Skips other0 regardless of -s/-b; prints skipped count on exit. No range check, and still uses sum(f[4..19])
Offline decoder	decoder.py: is_other0()	Skips other0; prints skipped count to stderr. No range check, and still uses sum(frame[4:])
Anomaly watcher	anomaly.c/.h	Only sees stick records from parse_nrf_read_buffer(); tests/test_anomaly.c spike frames use in-range values (wheel 364) so they still reach it
Commit map
Commit	Content
3ed4f07, 0e2001b, bc221a5	Anomaly watcher, CLI flags and hooks, CI
0d246c1	Collector classification (stick / other0 / unknown), new record output, counters, tests
7be1c0d	rc3_nrf_frame.h, rc3_input decode/apply/counters/tests, rc3_driver stderr counters, gfsk_rc_decode.c and decoder.py skip other0
dcb2d3c	Collector: f[4] 0..5 signature, wheel range check, test updates (test_anomaly.c spike wheel 300 -> 364)
e42db6e	rc3_nrf_frame.h: wheel range check; test_wheel_is_range_checked
How to confirm the implementation matches these notes
Host test commands and expected results (x86, as run on 2026-12-20)
sh
# collector (66 checks)
gcc -std=gnu11 -O0 -g -Wall -Wextra -Werror -fsanitize=address,undefined -I. \
  tests/test_duss_tap.c duss_decode.c out_ring.c stats.c anomaly.c proc_stub.c -lm -pthread && ./a.out
# anomaly (34 checks); needs the decoder, ring and stats sources linked as well
# rc3_input (76 checks), proto map (12 checks)
gcc -O0 -g -Wall -Wextra -Werror -fsanitize=address,undefined -Irc3_input \
  rc3_input/tests/test_rc3_input.c rc3_input/rc3_input.c -lm -pthread && ./a.out
gcc -std=c11 -O2 -Wall -Wextra -Werror -I. gfsk_rc_decode.c -o gfsk_rc_decode   # build.sh flags
proc_stub.c in those commands is a local stand-in for proc_lookup.c/ptrace_core.c symbols; in the repo, use the CI job definitions in .github/workflows/ci-tests-and-coverage.yml. Results quoted above are from a sandbox run; CI status was not observed and the aarch64 ptrace worker (#if defined(__aarch64__) in rc3_input.c) is not compiled on the host, so it was only syntax-reviewed (the only host errors with -D__aarch64__ were the expected x86 user_regs_struct.regs ones, none in the edited region).

Test-to-rule map
Rule or claim	Test (file::function)
other0 has a valid checksum under 5..19	test_duss_tap.c::test_nrf_classification, test_rc3_input.c::test_other0_never_becomes_channels (both use the real captured frames below)
other0 is not decoded, counted, and emitted as its own record	test_nrf_classification (collector); JSON line format in test_json_formatting
other0 never alters consumer state	test_other0_never_becomes_channels (sentinel memcmp), test_state_apply_hides_other_records, test_one_hertz_stream (995 stick frames, 5 other0, roll never leaves 1024)
Wheel range check	collector test_nrf_signature_and_wheel_range; rc3_input test_wheel_is_range_checked (0, 300, 343, 1705, 2000, 2047 unknown; 344, 364, 1024, 1684, 1704 stick; glitch frame leaves last good wheel)
f[4] 0..5 are not variants; 6 is	test_nrf_signature_and_wheel_range (collector)
Unknown output cap (32 then every 100th) and quiet mode	test_nrf_classification
Bit extraction has no cross-talk	test_decode_and_crosstalk (0/2047 via rc3_nrf_classify, 364/1684 and 1684/364 via the decoder)
Watcher still works after classification	test_anomaly.c (34 checks)
Real frames used as fixtures (copy these to re-verify):

Idle stick: 96 14 00 e9 00 02 00 00 00 04 20 5b 00 08 40 00 0c 00 0c 08 (centred 1024/1024/364/1024/1024, f[18]=0c, f[19]=08).

other0: 96 14 00 7e 02 02 00 01 91 90 26 00 00 00 00 00 1c ee 2a 00 (decodes to roll 145; b10 = 0x26 = 38).

Replaying a capture end to end
sh
./gfsk_rc_decode -j capture.bin | head                 # no roll==145 lines; stderr reports skipped other0
python3 decoder.py capture.bin | grep -c '"roll":145'  # expect 0
Synthetic replay (12 slots of 4096 bytes, frame at 0x20, two of them other0) gave 10 output lines from both tools and none with roll 145.

Re-validating on a new capture
Run rc3_raw_analyze.py on a fresh --raw-dump and check: record types in section 2/5 of report.md (any type other than the two above means the classifier needs updating), stick frames outside 344..1704: none, and checksum only row of the rule table (other0 wrongly kept should be non-zero only for the checksum-only rule).

Open issues and risks introduced or found here
Checksum rule inconsistency (confirmed by reading the code, not run on a capture): gfsk_rc_decode.c (calc_checksum, sums from index 4) and decoder.py (sum(frame[4:])) use sum(f[4..19]). That equals the correct stored value plus f[4], so it passes only when f[4]==0. In the 120 s capture that is 125 of 23,609 stick frames (0.5%); by arithmetic these tools would drop the rest unless -b/--include-bad-chk is used. This resolves the "Checksum consistency" open item above with the answer "not consistent". Not fixed yet because test/tests_cross_validate.py (not read) may depend on it.

Range check not applied in gfsk_rc_decode.c / decoder.py: they filter only other0. An unknown record with a valid checksum would still be delivered by them.

Constants are duplicated between duss_tap.h and rc3_nrf_frame.h (and the signature in decoder.py); a header comment is the only guard. A future change must update all three.

Range check is a second line of defence only: a record type that keeps all channels in 344..1704 and is not matched by the other0 signature would still be decoded as sticks. The 120 s capture had none.

stick_variants signature is descriptive, not enforced. It never rejects a frame.

Meaning of f[4] (0..5), f[10] of other0 (6-bit, irregular), f[18]/f[19] bits beyond the documented switches, and the purpose of other0 itself are unknown.

Unexplained: the offset-0 vs 0x20 difference between captures, and the cause of the 161 spacing gaps.

On-device validation pending: the fix has not been confirmed in Doom itself on the goggles; confirm that the 1 Hz jumps are gone and that rc3_driver reports other0 near 1 per second and unknown=0.

Process notes
Repository directory listings through the connector can return a stale ref; pass an explicit commit sha when checking recently pushed files (seen again on 2026-12-20, where an unpinned listing of duss_ptrace_collector showed pre-anomaly file sizes).

Writing a test fixture to simulate a spike with an out-of-range wheel (value 300) silently stopped working once the wheel was range-checked: 18 anomaly tests failed. When tightening a validity rule, search the existing tests for fixtures that relied on the old looseness.

A first-pass hypothesis from a short idle capture (f[4] 0/1, byte 10 as a counter) was wrong; the 120 s active capture corrected both. Prefer a capture with all controls moving before encoding a guess into a classifier.
