import argparse
import struct
from collections import Counter, defaultdict

SLOT_SIZE = 0x1000

def iter_slots(path: str):
    with open(path, "rb") as f:
        data = f.read()
    for idx in range(len(data) // SLOT_SIZE):
        slot = data[idx * SLOT_SIZE : (idx + 1) * SLOT_SIZE]
        if any(slot):
            yield idx, slot

def extract_frames_in_slot(slot: bytes):
    """Find 0x96 length-prefixed frames and any 0x55 markers inside a slot."""
    frames = []
    pos = 0x20
    while pos + 4 <= SLOT_SIZE:
        if slot[pos] == 0x96:
            length = slot[pos + 1]
            if 4 <= length <= 0x100 and pos + length <= SLOT_SIZE:
                frames.append((pos, slot[pos : pos + length]))
                pos += length
                continue
        pos += 1
    duss_offsets = [i for i in range(0x20, SLOT_SIZE - 1) if slot[i] == 0x55]
    return frames, duss_offsets

def analyze_one(path: str, top_k: int = 12):
    slots = list(iter_slots(path))
    n_slots = len(slots)
    if n_slots == 0:
        print(f"{path}: no non-empty slots")
        return

    # 1. Per-offset value sets and bit-toggle counts across entire 0x1000 slot
    byte_vals = defaultdict(Counter)
    slot_frames = Counter()
    frame_payload_vals = defaultdict(lambda: defaultdict(Counter))

    for idx, slot in slots:
        frames, _ = extract_frames_in_slot(slot)
        for off, fr in frames:
            key = (fr[0], fr[1])
            slot_frames[key] += 1
            for i, b in enumerate(fr):
                frame_payload_vals[key][i][b] += 1

        # Track non-zero offsets with moderate activity (avoids pure timestamps/noise)
        for off in range(0x20, min(SLOT_SIZE, 0x120)):
            b = slot[off]
            if b != 0:
                byte_vals[off][b] += 1

    print(f"=== {path} ({n_slots} non-empty slots) ===")
    print("Frames found (magic, len): count")
    for (m, l), c in slot_frames.most_common():
        print(f"  0x{m:02x} len=0x{l:02x}: {c}")

    # 2. Rank frame bytes by bit-mask change count (excluding exact timestamps)
    print("\nTop frame bytes by toggling bitmask (looking for ~10-pulse switches):")
    candidates = []
    for (m, l), offsets in frame_payload_vals.items():
        for off, cnts in offsets.items():
            if len(cnts) < 2:
                continue
            vals = list(cnts.keys())
            xor_mask = 0
            for v in vals[1:]:
                xor_mask |= (vals[0] ^ v)
            # Score: prefer 2-4 distinct values or low/medium cardinality (buttons/detents)
            card_penalty = abs(len(cnts) - 3)
            candidates.append((card_penalty, -xor_mask.bit_count(), m, l, off, xor_mask, cnts))

    candidates.sort()
    for _, _, m, l, off, xor_mask, cnts in candidates[:top_k]:
        top_vals = ", ".join(f"0x{k:02x}:{v}" for k, v in cnts.most_common(6))
        print(f"  frame 0x{m:02x}/0x{l:02x}[{off:2d}] mask=0b{xor_mask:08b} ({len(cnts)} uniq) -> {top_vals}")

    # 3. Check slot-level offsets for 10-transition pulse trains
    print("\nSlot offsets (+0x20..+0x11f) with 6..40 state transitions (candidate pulse/trigger):")
    pulse_hits = []
    for off in range(0x20, min(SLOT_SIZE, 0x120)):
        seq = [slot[off] for _, slot in slots]
        transitions = sum(1 for i in range(1, len(seq)) if seq[i] != seq[i - 1])
        uniq = len(set(seq))
        if 2 <= uniq <= 16 and 6 <= transitions <= 60:
            pulse_hits.append((abs(transitions - 20), off, uniq, transitions, Counter(seq).most_common(4)))
    pulse_hits.sort()
    for _, off, uniq, tr, common in pulse_hits[:top_k]:
        c_str = ", ".join(f"0x{k:02x}:{v}" for k, v in common)
        print(f"  slot[0x{off:03x}] uniq={uniq:2d} transitions={tr:2d} -> {c_str}")

    return slots, frame_payload_vals

def compare_two(path_a: str, path_b: str):
    slots_a, frames_a = analyze_one(path_a, top_k=6)
    print()
    slots_b, frames_b = analyze_one(path_b, top_k=6)

    print("\n=== Cross-capture XOR diff on shared frame types ===")
    for key in sorted(set(frames_a) & set(frames_b)):
        m, l = key
        for off in range(l):
            va = set(frames_a[key][off].keys())
            vb = set(frames_b[key][off].keys())
            if va != vb:
                print(
                    f"  frame 0x{m:02x}/0x{l:02x}[{off:2d}] "
                    f"A={[f'0x{x:02x}' for x in sorted(va)]} "
                    f"B={[f'0x{x:02x}' for x in sorted(vb)]}"
                )

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("captures", nargs="+")
    ap.add_argument("--compare", action="store_true", help="Compare first two captures")
    args = ap.parse_args()
    if args.compare and len(args.captures) >= 2:
        compare_two(args.captures[0], args.captures[1])
    else:
        for p in args.captures:
            analyze_one(p)
            print()
