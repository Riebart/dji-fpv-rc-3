import argparse
import struct
from collections import Counter

SLOT_SIZE = 0x1000

def extract_96_frames(data: bytes):
    """Yield (slot_idx, offset_in_slot, frame_bytes, checksum_ok) for 0x96 frames."""
    total_slots = len(data) // SLOT_SIZE
    for slot_idx in range(total_slots):
        slot = data[slot_idx * SLOT_SIZE : (slot_idx + 1) * SLOT_SIZE]
        if not any(slot):
            continue

        # Walk from +0x20 (where records start in these captures)
        pos = 0x20
        while pos + 4 <= SLOT_SIZE:
            if slot[pos] != 0x96:
                break
            length = slot[pos + 1]
            if length < 4 or pos + length > SLOT_SIZE:
                break
            frame = slot[pos : pos + length]
            chk_ok = (sum(frame[4:]) & 0xFF) == frame[3]
            yield slot_idx, pos, frame, chk_ok
            pos += length

def analyze_capture(path: str, show_transitions: bool = False):
    with open(path, "rb") as f:
        data = f.read()

    by_len = Counter()
    rc_payloads = []  # (slot_idx, payload_bytes[4:20])

    for slot_idx, pos, frame, chk_ok in extract_96_frames(data):
        key = (frame[1], frame[2], chk_ok)
        by_len[key] += 1
        if frame[1] == 0x14 and chk_ok:
            rc_payloads.append((slot_idx, frame[4:20]))

    print(f"=== {path} ===")
    print("Frame types (len, byte2, chk_ok): count")
    for k, v in by_len.most_common():
        print(f"  len=0x{k[0]:02x} b2=0x{k[1]:02x} chk_ok={str(k[2]):5s} : {v}")

    if not rc_payloads:
        print("No valid 0x96 0x14 RC frames found.")
        return

    # Find which payload bytes (0..15, corresponding to frame bytes 4..19) vary
    print(f"\nValid 0x96 0x14 RC frames: {len(rc_payloads)}")
    varying = []
    for i in range(16):
        vals = sorted({p[i] for _, p in rc_payloads})
        if len(vals) > 1:
            varying.append((i, vals))
            # Bitmask of bits that actually toggled
            or_diff = 0
            base = vals[0]
            for v in vals[1:]:
                or_diff |= (base ^ v)
            print(
                f"  frame[{i+4:2d}] (payload[{i:2d}]): "
                f"vals={[f'0x{v:02x}' for v in vals]}  "
                f"changing_bits=0b{or_diff:08b}"
            )

    if not varying:
        print("  All RC payloads identical.")
        return

    if show_transitions:
        print("\nState transitions (deduplicated):")
        prev = None
        for slot_idx, p in rc_payloads:
            state = tuple(p[i] for i, _ in varying)
            if state != prev:
                s_str = " ".join(f"f[{i+4}]=0x{p[i]:02x}" for i, _ in varying)
                print(f"  slot 0x{slot_idx:04x}: {s_str}")
                prev = state

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("captures", nargs="+")
    ap.add_argument("-t", "--transitions", action="store_true", help="Show state transitions in order")
    args = ap.parse_args()
    for path in args.captures:
        analyze_capture(path, args.transitions)
        print()
