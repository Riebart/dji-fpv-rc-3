import argparse
from collections import Counter

SLOT_SIZE = 0x1000
PAYLOAD_START = 4
PAYLOAD_LEN = 16


def extract_96_14_payloads(path: str, require_chk: bool = True) -> list[bytes]:
    with open(path, "rb") as f:
        data = f.read()

    payloads: list[bytes] = []
    for slot_idx in range(len(data) // SLOT_SIZE):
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


def bits_lsb(buf: bytes, start: int, width: int) -> int:
    val = 0
    for i in range(width):
        pos = start + i
        if (buf[pos >> 3] >> (pos & 7)) & 1:
            val |= 1 << i
    return val


def bits_msb(buf: bytes, start: int, width: int) -> int:
    val = 0
    for i in range(width):
        pos = start + i
        if (buf[pos >> 3] >> (7 - (pos & 7))) & 1:
            val |= 1 << (width - 1 - i)
    return val


def mean(xs: list[float]) -> float:
    return sum(xs) / len(xs) if xs else 0.0


def variance(xs: list[float]) -> float:
    if len(xs) < 2:
        return 0.0
    m = mean(xs)
    return sum((x - m) ** 2 for x in xs) / len(xs)


def cluster_yaw_regimes(yaw_vals: list[int]) -> list[int]:
    """Bucket yaw into 3 coarse regimes (left/centre/right) using quantiles."""
    s = sorted(yaw_vals)
    q1 = s[len(s) // 3]
    q2 = s[(2 * len(s)) // 3]
    # If yaw barely moved in a single-axis file, collapse to 1 bucket.
    if q2 - q1 < 40:
        return [0] * len(yaw_vals)
    regimes = []
    for v in yaw_vals:
        if v <= q1:
            regimes.append(0)
        elif v <= q2:
            regimes.append(1)
        else:
            regimes.append(2)
    return regimes


def bit_activity_map(payloads: list[bytes], start_bit: int = 60, end_bit: int = 96) -> None:
    print(f"Bit toggle counts (LSB-first payload bits {start_bit}..{end_bit - 1}):")
    counts = []
    for b in range(start_bit, end_bit):
        seq = [(p[b >> 3] >> (b & 7)) & 1 for p in payloads]
        toggles = sum(1 for i in range(1, len(seq)) if seq[i] != seq[i - 1])
        counts.append((b, toggles))
    max_t = max((t for _, t in counts), default=1) or 1
    for b, t in counts:
        bar = "#" * int(round((t / max_t) * 24))
        print(f"  bit {b:2d} (f[{4 + (b >> 3):2d}].{b & 7}): {t:3d} {bar}")


def score_hypotheses(payloads: list[bytes], yaw_start: int = 65, yaw_width: int = 11) -> None:
    yaw_vals = [bits_lsb(p, yaw_start, yaw_width) for p in payloads]
    regimes = cluster_yaw_regimes(yaw_vals)
    regime_counts = Counter(regimes)
    print(f"\nYaw[{yaw_start}:{yaw_start + yaw_width}] regime buckets: {dict(sorted(regime_counts.items()))}")

    # 1. Check boundary-bit leakage between yaw's top bits and candidate wheel start bits.
    print("\nBoundary bit correlation with Yaw regimes (high = yaw bleed into bit):")
    total_var_r = variance([float(r) for r in regimes])
    for b in range(70, 84):
        bits = [float((p[b >> 3] >> (b & 7)) & 1) for p in payloads]
        vb = variance(bits)
        if vb == 0 or total_var_r == 0:
            corr = 0.0
        else:
            mr = mean([float(r) for r in regimes])
            mb = mean(bits)
            cov = sum((regimes[i] - mr) * (bits[i] - mb) for i in range(len(payloads))) / len(payloads)
            corr = cov / ((total_var_r * vb) ** 0.5)
        print(f"  bit {b:2d}: corr_with_yaw_regime={corr:+.3f}  bit_var={vb:.3f}")

    # 2. Compare wheel packing hypotheses using within-regime vs between-regime variance.
    # A clean wheel field should have:
    #   - high total variance (it moves across left/centre/right)
    #   - low between/total ratio (Yaw regime changes do NOT shift it)
    hyps = [
        ("lsb", 74, 11),
        ("lsb", 75, 10),
        ("lsb", 75, 11),
        ("lsb", 76, 10),
        ("lsb", 76, 11),
        ("lsb", 76, 12),
        ("lsb", 77, 11),
        ("msb", 75, 11),
        ("msb", 76, 11),
        ("msb", 77, 11),
    ]
    print("\nWheel packing hypotheses (lower bleed_ratio = better isolation from Yaw):")
    for order, start, width in hyps:
        fn = bits_lsb if order == "lsb" else bits_msb
        vals = [fn(p, start, width) for p in payloads]
        fvals = [float(v) for v in vals]
        tot_var = variance(fvals)
        if tot_var == 0:
            continue

        # Within-regime variance weighted by bucket size
        within_var = 0.0
        regime_means = {}
        for r in sorted(set(regimes)):
            bucket = [float(vals[i]) for i in range(len(vals)) if regimes[i] == r]
            regime_means[r] = (min(bucket), max(bucket), round(mean(bucket), 1))
            within_var += (len(bucket) / len(vals)) * variance(bucket)

        between_var = max(0.0, tot_var - within_var)
        bleed_ratio = between_var / tot_var
        print(
            f"  {order} [{start:2d}:{start + width:2d}] w={width:2d}  "
            f"range={min(vals):4d}..{max(vals):4d} uniq={len(set(vals)):2d}  "
            f"bleed={bleed_ratio:.3f}  buckets={regime_means}"
        )


def main() -> None:
    ap = argparse.ArgumentParser(description="Verify Yaw vs Wheel bit-packing & crosstalk.")
    ap.add_argument("crosstalk", help="Path to wheel_yaw_crosstalk.bin")
    ap.add_argument("--wheel", help="Optional wheel.bin for comparison")
    ap.add_argument("--yaw", help="Optional yaw.bin for comparison")
    ap.add_argument("--no-chk", action="store_true", help="Include bad-checksum frames")
    args = ap.parse_args()

    req_chk = not args.no_chk
    xt_payloads = extract_96_14_payloads(args.crosstalk, require_chk=req_chk)
    print(f"=== {args.crosstalk} ({len(xt_payloads)} frames) ===")
    bit_activity_map(xt_payloads, 60, 96)
    score_hypotheses(xt_payloads, yaw_start=65, yaw_width=11)

    for label, path in (("wheel", args.wheel), ("yaw", args.yaw)):
        if not path:
            continue
        ps = extract_96_14_payloads(path, require_chk=req_chk)
        print(f"\n=== {label}: {path} ({len(ps)} frames) ===")
        bit_activity_map(ps, 60, 96)


if __name__ == "__main__":
    main()
