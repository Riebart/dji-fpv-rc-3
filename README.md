# DJI GFSK RC 3 Decoder & Reverse Engineering Notes

Tools and documentation for decoding **0x96 0x14** GFSK controller frames captured from `/dev/slave_nrf52810_rx` on **DJI Goggles 3**, along with a portable C streaming decoder, binary/JSONL readers, and the `/dev` reverse-engineering suite.

## Structure & Findings

### Frame Layout (`0x96 0x14`, 20 Bytes)
Captures are organized in `0x1000`-byte (4096-byte) ring slots, with `0x96 0x14` frames typically starting at offset `0x20` (though the C decoder also scans/resyncs on SOF and length):

| Offset | Size | Meaning |
| :--- | :--- | :--- |
| `frame[0]` | 1 B | Start-of-frame marker (`0x96`) |
| `frame[1]` | 1 B | Frame length (`0x14` = 20 bytes) |
| `frame[2]` | 1 B | Type / flags (`0x00` in observed RC frames) |
| `frame[3]` | 1 B | Additive checksum: `sum(frame[4:20]) & 0xFF` |
| `frame[4:20]` | 16 B | Payload (128 bits, indexed `0..127` in LSB-first helpers) |

### Stick & Wheel Bitfields (LSB-First, 11-Bit)
All five analog controls are packed contiguously as **11-bit LSB-first** fields inside the payload (`frame[4:20]`):

| Control | Payload bit range | Approx. frame bytes | Rest / notes |
| :--- | :--- | :--- | :--- |
| **Roll** | `32:43` | `frame[8..9]` | Centered ~`1024`; confirmed via 4x4 cross-talk matrix |
| **Pitch** | `43:54` | `frame[9..10]` | Centered ~`1024` |
| **Throttle** | `54:65` | `frame[10..12]` | Bottom at rest (~`364`) |
| **Yaw** | `65:76` | `frame[12..13]` | Centered ~`1024`; toggles stop at bit `75` |
| **Wheel** | `76:87` | `frame[13..15]` | Centered ~`1024`; toggles start at bit `76`, end at bit `86` |

### Switches (Bytes `18`–`19`)
- **Right 3-position switch:** `frame[18] & 0x0C` (observed return-to-rest / momentary behavior in captures; keep raw mask rather than assuming a fixed enum).
- **Right shoulder:** `frame[19] & 0x01`
- **Left 3-position switch:** `(frame[19] & 0x0C) >> 2`
- **Left shoulder:** `frame[19] & 0x10`

### Remaining / Unconfirmed Areas
- Payload bits `0:31` (`frame[4:7]`) and `87:127` (`frame[15:19]` outside switch masks) are not yet fully decoded.
- Controls such as the right trigger were not observed in `0x96 0x14` captures and may live in another stream, message class, or multiplexed slot.

## Repository Components

- `rc_proto.h`: Shared `rc_frame_out_t` struct (40 bytes with `_Static_assert` ABI check) used by the C decoder and binary reader.
- `gfsk_rc_decode.c`: Portable C streaming decoder using `poll()` + non-blocking `read()`, SOF/length resync, checksum gating (`-s`, `-b`), binary output (default), and compact JSONL output (`-j`).
- `reader.c`: C binary consumer reading `rc_frame_out_t` from `stdin` with partial-read safety.
- `decoder.py`: Offline `.bin` capture decoder emitting compact JSONL per slot.
- `read_rc.py`: Python consumer supporting both JSONL (`-j`) and binary struct unpacking (`<QIIIII6B5x`).
- `dev/`: Reverse-engineering and verification scripts (see [dev/README.md](dev/README.md)).
- `RESEARCH_LOG.md`: Chronological record of captures, commands, hypotheses, and lessons learned (see [RESEARCH_LOG.md](RESEARCH_LOG.md)).

## Building & Running

```sh
# Compile C decoder and binary reader
${CC:-gcc} -O2 -Wall -Wextra -std=c11 -I. gfsk_rc_decode.c -o gfsk_rc_decode
${CC:-gcc} -O2 -Wall -Wextra -std=c11 -I. reader.c -o reader

# Replay a capture as JSONL or binary
./gfsk_rc_decode -j dev/data/throttle.bin | head -n 5
./gfsk_rc_decode dev/data/throttle.bin | ./reader

# Live watch on Goggles 3 (JSONL or binary -> Python reader)
./gfsk_rc_decode -j /dev/slave_nrf52810_rx | python3 read_rc.py -j
./gfsk_rc_decode /dev/slave_nrf52810_rx | python3 read_rc.py

# Offline file decoder
python3 decoder.py --strict-chk dev/data/throttle.bin dev/data/yaw.bin
```

## Comparison With Downstream `strace` Approach

An external mod (`skermiebrotech_btcontroller`) takes a different vantage point by attaching `strace -f -p $(pidof dji_gfsk_agent) -e trace=sendto -x -s 800` to capture 37-byte DUSS uplink datagrams (`class 0x1c`, sender `0x0e03`, fd `13`).

- **Agreement:** Both confirm 4 contiguous 11-bit LSB-first AETR stick channels (with different bit offsets because one indexes the 20-byte `0x96 0x14` frame and the other indexes the 37-byte DUSS packet).
- **Trade-offs:** `strace` single-stepping drops the uplink from ~199 Hz to ~20 Hz (bench-only) and risks text-line truncation, whereas direct `/dev/slave_nrf52810_rx` decoding avoids `ptrace` overhead.
- **Complementary value:** Downstream DUSS traces are still useful as a temporary bench probe to see what `dji_gfsk_agent` forwards (such as dial/arm multiplexing or missing triggers) once aircraft-connected captures are available.