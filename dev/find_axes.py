import argparse
import struct
from collections import defaultdict

SLOT_SIZE = 0x1000

def extract_96_14_payloads(path: str, require_chk: bool = True):
    with open(path, "rb") as f:
        data = f.read()

    payloads = []  # (slot_idx, payload_bytes[4:20])
    total_slots = len(data) // SLOT_SIZE
    for slot_idx in range(total_slots):
        slot = data[slot_idx * SLOT_SIZE : (slot_idx + 1) * SLOT_SIZE]
        if not any(slot):
            continue
        pos = 0x20
        while pos + 4 <= SLOT_SIZE:
            if slot[pos] != 0x96:
                break
            length = slot[pos + 1]
            if length < 4 or pos + length > SLOT_SIZE:
                break
            frame = slot[pos : pos + length]
            chk_ok = (sum(frame[4:]) & 0xFF) == frame[3]
            if length == 0x14 and (chk_ok or not require_chk):
                payloads.append((slot_idx, frame[4:20]))
            pos += length
    return payloads

def sweep_score(vals: list[int]) -> tuple[float, int, int, int]:
    """Return (score, span, unique_count, net_travel) for a 1D series."""
    if len(vals) < 4:
        return (0.0, 0, len(set(vals)), 0)
    mn, mx = min(vals), max(vals)
    span = mx - mn
    uniq = len(set(vals))
    if span == 0 or uniq < 4:
        return (0.0, span, uniq, 0)

    deltas = [vals[i] - vals[i - 1] for i in range(1, len(vals))]
    abs_deltas = [abs(d) for d in deltas]
    total_path = sum(abs_deltas)
    net_travel = abs(vals[-1] - vals[0])

    # Smoothness: penalize huge jumps relative to span, reward high unique/span
    # Also reward directional consistency (sign persistence) for end-to-end slides
    nonzero_signs = [1 if d > 0 else (-1 if d < 0 else 0) for d in deltas if d != 0]
    if nonzero_signs:
        sign_changes = sum(1 for i in range(1, len(nonzero_signs)) if nonzero_signs[i] != nonzero_signs[i - 1])
        persistence = 1.0 - (sign_changes / max(1, len(nonzero_signs)))
    else:
        persistence = 0.0

    # Normalize span by max possible for its width (handled outside or via log)
    continuity = (total_path / max(1, span))  # ~1-3 for clean sweep, huge for noise
    smooth_factor = 1.0 / (1.0 + max(0.0, continuity - 4.0) * 0.15)
    score = span * (uniq ** 0.35) * (0.4 + 0.6 * persistence) * smooth_factor
    return (score, span, uniq, net_travel)

def candidate_fields(payloads: list[tuple[int, bytes]]):
    n = len(payloads)
    plen = min(len(p) for _, p in payloads)
    fields = []

    # 8-bit fields (frame index = off + 4)
    for off in range(plen):
        vals = [p[off] for _, p in payloads]
        fields.append(("u8", f"f[{off+4}]", 255, vals))

    # 16-bit LE & BE fields (every byte offset, not just aligned)
    for off in range(plen - 1):
        vals_le = [struct.unpack_from("<H", p, off)[0] for _, p in payloads]
        vals_be = [struct.unpack_from(">H", p, off)[0] for _, p in payloads]
        fields.append(("u16le", f"f[{off+4}:{off+6}]", 65535, vals_le))
        fields.append(("u16be", f"f[{off+4}:{off+6}]", 65535, vals_be))

    # Also test 12-bit packed pairs if 3 bytes are available (common in RC links)
    for off in range(plen - 2):
        ch0 = [p[off] | ((p[off + 1] & 0x0F) << 8) for _, p in payloads]
        ch1 = [(p[off + 1] >> 4) | (p[off + 2] << 4) for _, p in payloads]
        fields.append(("u12p0", f"f[{off+4}:{off+7}]", 4095, ch0))
        fields.append(("u12p1", f"f[{off+4}:{off+7}]", 4095, ch1))

    scored = []
    for kind, label, max_v, vals in fields:
        score, span, uniq, net = sweep_score(vals)
        pct = (span / max_v) * 100.0
        scored.append((score, kind, label, min(vals), max(vals), span, pct, uniq, net))
    scored.sort(reverse=True)
    return scored

def analyze_axis_file(path: str, top_n: int = 10, require_chk: bool = True):
    payloads = extract_96_14_payloads(path, require_chk=require_chk)
    print(f"=== {path} ({len(payloads)} valid 0x96 0x14 frames) ===")
    if len(payloads) < 4:
        print("  Not enough frames.")
        return {}

    scored = candidate_fields(payloads)
    best_by_label = {}
    for score, kind, label, mn, mx, span, pct, uniq, net in scored[:top_n]:
        print(
            f"  {kind:6s} {label:11s}  score={score:9.1f}  "
            f"range={mn:5d}..{mx:5d} (span={span:5d}, {pct:5.1f}% of max)  "
            f"uniq={uniq:3d}  net={net:5d}"
        )
        key = (kind, label)
        if key not in best_by_label:
            best_by_label[key] = score
    return best_by_label

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("captures", nargs="+", help="e.g. throttle.bin yaw.bin roll.bin pitch.bin")
    ap.add_argument("-n", "--top", type=int, default=10)
    ap.add_argument("--no-chk", action="store_true", help="Include frames failing byte[3] checksum")
    args = ap.parse_args()

    per_file = {}
    for p in args.captures:
        per_file[p] = analyze_axis_file(p, top_n=args.top, require_chk=not args.no_chk)
        print()

    if len(args.captures) >= 2:
        print("=== Cross-capture specificity (highest score in one file vs others) ===")
        all_keys = sorted({k for d in per_file.values() for k in d})
        for kind, label in all_keys:
            scores = {p: per_file[p].get((kind, label), 0.0) for p in args.captures}
            best_p = max(scores, key=scores.get)
            best_s = scores[best_p]
            second_s = sorted(scores.values())[-2]
            if best_s > 0 and best_s > second_s * 1.8:
                others = ", ".join(f"{p}={scores[p]:.0f}" for p in args.captures if p != best_p)
                print(f"  {kind:6s} {label:11s} -> peaks on {best_p} ({best_s:.0f}; others: {others})")

if __name__ == "__main__":
    main()
