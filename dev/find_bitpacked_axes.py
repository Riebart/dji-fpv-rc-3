import argparse
from collections import defaultdict

SLOT_SIZE = 0x1000
PAYLOAD_START = 4   # frame[4:20] = 16 bytes = 128 bits
PAYLOAD_LEN = 16


def extract_96_14_payloads(path: str, require_chk: bool = True) -> list[bytes]:
    with open(path, "rb") as f:
        data = f.read()

    payloads: list[bytes] = []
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
                payloads.append(frame[PAYLOAD_START : PAYLOAD_START + PAYLOAD_LEN])
            pos += length
    return payloads


def bits_to_int_lsb(buf: bytes, bit_offset: int, width: int) -> int:
    """Extract `width` bits starting at LSB-first `bit_offset` across `buf`."""
    val = 0
    for i in range(width):
        b_idx = (bit_offset + i) >> 3
        shift = (bit_offset + i) & 7
        if (buf[b_idx] >> shift) & 1:
            val |= 1 << i
    return val


def bits_to_int_msb(buf: bytes, bit_offset: int, width: int) -> int:
    """Extract `width` bits starting at MSB-first `bit_offset` across `buf`."""
    val = 0
    for i in range(width):
        pos = bit_offset + i
        b_idx = pos >> 3
        shift = 7 - (pos & 7)
        if (buf[b_idx] >> shift) & 1:
            val |= 1 << (width - 1 - i)
    return val


def sweep_score(vals: list[int], width: int) -> tuple[float, int, int, int, float]:
    n = len(vals)
    if n < 4:
        return (0.0, 0, len(set(vals)), 0, 0.0)

    mn, mx = min(vals), max(vals)
    span = mx - mn
    uniq = len(set(vals))
    max_possible = (1 << width) - 1
    if span == 0 or uniq < 4 or max_possible == 0:
        return (0.0, span, uniq, 0, 0.0)

    deltas = [vals[i] - vals[i - 1] for i in range(1, n)]
    abs_deltas = [abs(d) for d in deltas]
    total_path = sum(abs_deltas)
    net = abs(vals[-1] - vals[0])

    # Penalize rare 1-frame spikes/glitches (95th percentile vs max)
    sorted_vals = sorted(vals)
    p02 = sorted_vals[max(0, int(0.02 * (n - 1)))]
    p98 = sorted_vals[min(n - 1, int(0.98 * (n - 1)))]
    robust_span = max(1, p98 - p02)
    outlier_ratio = span / robust_span

    # Directional persistence (rewarding an end-to-end slide over jitter)
    signs = [1 if d > 0 else (-1 if d < 0 else 0) for d in deltas if d != 0]
    if signs:
        sign_changes = sum(1 for i in range(1, len(signs)) if signs[i] != signs[i - 1])
        persistence = 1.0 - (sign_changes / len(signs))
    else:
        persistence = 0.0

    # Smoothness: compare total travel to robust span
    continuity = total_path / robust_span
    smooth_factor = 1.0 / (1.0 + max(0.0, continuity - 3.0) * 0.2)
    outlier_penalty = 1.0 / (1.0 + max(0.0, outlier_ratio - 1.35) * 1.5)

    fill_ratio = span / max_possible
    score = (
        fill_ratio
        * 1000.0
        * (uniq ** 0.45)
        * (0.35 + 0.65 * persistence)
        * smooth_factor
        * outlier_penalty
    )
    return (score, span, uniq, net, fill_ratio * 100.0)


def overlaps(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    return max(a_start, b_start) < min(a_end, b_end)


def analyze_file(
    path: str,
    widths: list[int],
    top_n: int,
    require_chk: bool,
    exclude_tail_bytes: int,
):
    payloads = extract_96_14_payloads(path, require_chk=require_chk)
    usable_bits = (PAYLOAD_LEN - exclude_tail_bytes) * 8
    print(f"=== {path} ({len(payloads)} valid 0x96 0x14 frames, bits 0..{usable_bits - 1}) ===")
    if len(payloads) < 4:
        print("  Not enough frames.")
        return {}

    candidates = []
    for order, fn in (("lsb", bits_to_int_lsb), ("msb", bits_to_int_msb)):
        for width in widths:
            for start in range(0, usable_bits - width + 1):
                vals = [fn(p, start, width) for p in payloads]
                score, span, uniq, net, fill_pct = sweep_score(vals, width)
                if score <= 0.0:
                    continue
                candidates.append(
                    (score, order, start, width, min(vals), max(vals), span, fill_pct, uniq, net)
                )

    candidates.sort(reverse=True)

    # Non-maximum suppression across overlapping (order, bit_range) so one axis doesn't flood top_n
    selected = []
    accepted_spans = []
    for item in candidates:
        score, order, start, width, mn, mx, span, fill_pct, uniq, net = item
        end = start + width
        if any(o == order and overlaps(s, e, start, end) for o, s, e in accepted_spans):
            continue
        selected.append(item)
        accepted_spans.append((order, start, end))
        if len(selected) >= top_n:
            break

    best_scores = {}
    for score, order, start, width, mn, mx, span, fill_pct, uniq, net in selected:
        f_start = PAYLOAD_START + (start // 8)
        f_end = PAYLOAD_START + ((start + width - 1) // 8)
        print(
            f"  {order} w={width:2d} bits[{start:3d}:{start+width:3d}] "
            f"(~f[{f_start:2d}..{f_end:2d}])  "
            f"score={score:7.1f}  range={mn:4d}..{mx:4d} (span={span:4d}, {fill_pct:5.1f}%)  "
            f"uniq={uniq:3d}  net={net:4d}"
        )
        best_scores[(order, start, width)] = score

    return best_scores


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("captures", nargs="+")
    ap.add_argument("--widths", default="8,10,11,12,13,14,16", help="Comma-separated bit widths")
    ap.add_argument("-n", "--top", type=int, default=8, help="Non-overlapping candidates per file")
    ap.add_argument("--no-chk", action="store_true", help="Include frames failing byte[3] checksum")
    ap.add_argument(
        "--exclude-tail-bytes",
        type=int,
        default=2,
        help="Ignore trailing switch bytes (default: 2 -> skips frame[18..19])",
    )
    args = ap.parse_args()

    widths = [int(x.strip()) for x in args.widths.split(",") if x.strip()]
    per_file = {}
    for path in args.captures:
        per_file[path] = analyze_file(
            path,
            widths=widths,
            top_n=args.top,
            require_chk=not args.no_chk,
            exclude_tail_bytes=args.exclude_tail_bytes,
        )
        print()

    if len(args.captures) >= 2:
        all_keys = sorted({k for d in per_file.values() for k in d})
        print("=== Cross-capture peaks (candidate field dominates one capture) ===")
        for key in all_keys:
            scores = {p: per_file[p].get(key, 0.0) for p in args.captures}
            best_p = max(scores, key=scores.get)
            best_s = scores[best_p]
            second_s = sorted(scores.values())[-2]
            if best_s > 0 and best_s > second_s * 1.6:
                order, start, width = key
                others = ", ".join(f"{p}={scores[p]:.0f}" for p in args.captures if p != best_p)
                print(
                    f"  {order} w={width:2d} bits[{start:3d}:{start+width:3d}] "
                    f"-> {best_p} ({best_s:.0f}; others: {others})"
                )


if __name__ == "__main__":
    main()
