import argparse
import struct
from collections import Counter

SLOT_SIZE = 0x1000

def is_printable_log(buf: bytes) -> bool:
    trimmed = buf.rstrip(b"\x00")
    if len(trimmed) < 12:
        return False
    printable = sum(32 <= b < 127 or b in (9, 10, 13) for b in trimmed)
    return (printable / len(trimmed)) > 0.80

def parse_capture(path: str, limit: int | None = None):
    with open(path, "rb") as f:
        data = f.read()

    total_slots = len(data) // SLOT_SIZE
    if limit is not None:
        total_slots = min(total_slots, limit)

    stats = Counter()
    rc_frames = []

    for idx in range(total_slots):
        slot = data[idx * SLOT_SIZE : (idx + 1) * SLOT_SIZE]
        if not any(slot):
            stats["empty"] += 1
            continue

        stats["non_empty"] += 1

        # Case A: standard envelope at +0x20, payload starting around +0x34
        if slot[0x20:0x22] == b"\x96\x14":
            env = slot[0x20:0x34]
            body = slot[0x34:].rstrip(b"\x00")
            flags = env[3]
            stats[f"env_flags_0x{flags:02x}"] += 1

            # Check for embedded ASCII log (often after 4-byte LE ts + 4-byte len/meta)
            text_off = next((i for i in range(len(body) - 8) if body[i:i+4] in (b"sync", b"upgr", b"send", b"RF_M", b"slee", b"ret:", b"up81")), None)
            if text_off is not None:
                stats["ascii_log"] += 1
                msg = body[text_off:].split(b"\x00", 1)[0].decode("ascii", errors="replace")
                print(f"slot={idx:04x} [LOG]    flags=0x{flags:02x} {msg}")
                continue

            # Check for inner 96 xx TLV/info frames
            if len(body) >= 12 and body[8] == 0x96:
                sub = body[8:12].hex()
                stats[f"inner_96_{body[9]:02x}"] += 1
                ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in body[8:48])
                print(f"slot={idx:04x} [TLV96]  sub={sub} ascii={ascii_part}")
                continue

            # Check for timestamped RC/binary block at start of body
            if len(body) >= 16:
                ts_le = struct.unpack("<I", body[:4])[0]
                if 0x60000000 <= ts_le <= 0x7FFFFFFF and body[4:6] == b"\x02\x00":
                    stats["rc_frame"] += 1
                    rc_frames.append((idx, "aligned", body[:64]))
                    print(f"slot={idx:04x} [RC]     ts=0x{ts_le:08x} head={body[4:24].hex(' ')}")
                    continue

            stats["other_aligned"] += 1
            print(f"slot={idx:04x} [ALIGN?] env={env.hex(' ')} head={body[:16].hex(' ')}")

        # Case B: unshifted / misaligned record starting at +0x20 (like 000cc020)
        elif slot[0x20:0x22] != b"\x00\x00":
            stats["misaligned"] += 1
            body = slot[0x20:].rstrip(b"\x00")
            print(f"slot={idx:04x} [SHIFT]  head={body[:24].hex(' ')}")
        else:
            stats["nonzero_prefix_only"] += 1

    print("\n--- Summary ---")
    for k, v in sorted(stats.items()):
        print(f"{k:24s} {v}")

    # Highlight bytes that vary across RC frames in this capture
    if len(rc_frames) >= 2:
        max_len = min(len(b) for _, _, b in rc_frames)
        varying = [
            off for off in range(max_len)
            if len({b[off] for _, _, b in rc_frames}) > 1
        ]
        print(f"\nRC frames: {len(rc_frames)} | varying byte offsets (relative to body+0): {varying}")

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("capture")
    ap.add_argument("--limit", type=int, default=None)
    args = ap.parse_args()
    parse_capture(args.capture, args.limit)
