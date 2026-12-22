#!/usr/bin/env python3
"""
rc3_raw_analyze.py - offline analysis of `duss_ptrace_tap --read-nrf --raw-dump N` captures.

Capture (on the goggles):
    ./duss_ptrace_tap --read-nrf --raw-dump 1031 --duration 120 > nrf.raw 2> nrf.log
Analyse (on a PC):
    python3 rc3_raw_analyze.py nrf.raw --out-dir analysis/
    python3 rc3_raw_analyze.py --selftest          # synthetic data, checks the tool itself

Raw dump record format (little-endian, from out_ring.c):
    u64 t_ns | u32 ret_len | u32 copy_len | copy_len bytes of the read() buffer

Outputs (stdout + --out-dir): report.md, spec.json (machine-readable handling spec),
other_frames.csv (every non-stick record), nosof_reads.csv.
Only the Python standard library is used.
"""
import argparse, collections, csv, itertools, json, math, os, re, struct, sys

SOF0, SOF1, FLEN, SLOT_OFF = 0x96, 0x14, 20, 0x20
AXES = [("roll", 32), ("pitch", 43), ("throttle", 54), ("yaw", 65), ("wheel", 76)]
HDR = struct.Struct("<QII")
DEFAULT_SIG_POS = (0, 1, 2, 4, 5, 6, 7, 15, 16, 17)
CHAN_BYTES = tuple(range(8, 15))
SIG_CANDIDATES = (0, 1, 2, 4, 5, 6, 7, 15, 16, 17)


def u11(frame, bit):
    v = 0
    for i in range(11):
        bp = bit + i
        b = 4 + bp // 8
        if b < len(frame):
            v |= ((frame[b] >> (bp % 8)) & 1) << i
    return v


def chan(frame):
    return [u11(frame, b) for _, b in AXES]


def chk_a(f):
    return sum(f[5:20]) & 0xFF


def chk_b(f):
    return sum(f[4:20]) & 0xFF


def pct(xs, p):
    if not xs:
        return float("nan")
    s = sorted(xs)
    return s[min(len(s) - 1, int(round((len(s) - 1) * p)))]


def mean(xs):
    return sum(xs) / len(xs) if xs else float("nan")


def sd(xs):
    if len(xs) < 2:
        return 0.0
    m = mean(xs)
    return math.sqrt(sum((x - m) ** 2 for x in xs) / (len(xs) - 1))


def pearson(a, b):
    if len(a) < 3 or len(a) != len(b):
        return float("nan")
    ma, mb = mean(a), mean(b)
    da = math.sqrt(sum((x - ma) ** 2 for x in a))
    db = math.sqrt(sum((x - mb) ** 2 for x in b))
    if da == 0 or db == 0:
        return float("nan")
    return sum((x - ma) * (y - mb) for x, y in zip(a, b)) / (da * db)


def hx(b):
    return " ".join("%02x" % x for x in b)


class Rec:
    __slots__ = ("i", "t", "ret", "data", "off", "ok", "frame", "sofs", "valid_extra", "kind", "cls")

    def __init__(self, i, t, ret, data):
        self.i, self.t, self.ret, self.data = i, t, ret, data
        self.off = None
        self.ok = False
        self.frame = None
        self.sofs = 0
        self.valid_extra = 0
        self.kind = None
        self.cls = None


def load(path):
    raw = sys.stdin.buffer.read() if path == "-" else open(path, "rb").read()
    recs, pos, skipped, truncated = [], 0, 0, False
    n = len(raw)
    while pos + HDR.size <= n:
        t, ret, cp = HDR.unpack_from(raw, pos)
        if cp > 4096 or cp > ret or ret > (1 << 20):
            pos += 1
            skipped += 1
            continue
        if pos + HDR.size + cp > n:
            truncated = True
            break
        recs.append(Rec(len(recs), t, ret, raw[pos + HDR.size: pos + HDR.size + cp]))
        pos += HDR.size + cp
    return recs, skipped, truncated


def find_primary(d):
    """Same search order as parse_nrf_read_buffer() in the collector."""
    if len(d) >= FLEN and d[0] == SOF0 and d[1] == SOF1:
        return 0
    if len(d) >= SLOT_OFF + FLEN and d[SLOT_OFF] == SOF0 and d[SLOT_OFF + 1] == SOF1:
        return SLOT_OFF
    i = d.find(bytes((SOF0, SOF1)))
    while i >= 0 and i + FLEN > len(d):
        i = d.find(bytes((SOF0, SOF1)), i + 1)
    return i if i >= 0 else None


def classify_records(recs):
    for r in recs:
        d = r.data
        r.off = find_primary(d)
        i = d.find(bytes((SOF0, SOF1)))
        while i >= 0:
            r.sofs += 1
            f = d[i:i + FLEN]
            if i != r.off and len(f) == FLEN and chk_a(f) == f[3]:
                r.valid_extra += 1
            i = d.find(bytes((SOF0, SOF1)), i + 1)
        if r.off is None:
            r.kind = "nosof"
        else:
            r.frame = d[r.off:r.off + FLEN]
            r.ok = chk_a(r.frame) == r.frame[3]
            r.kind = "frame" if r.ok else "badchk"


def region_profile(bufs):
    """bufs: equal-length bytes objects -> runs of zero / fixed (same in every record) / varying bytes."""
    if not bufs:
        return []
    n = len(bufs[0])
    kinds = []
    for p in range(n):
        vals = {b[p] for b in bufs}
        if len(vals) == 1:
            kinds.append("zero" if next(iter(vals)) == 0 else "fixed")
        else:
            kinds.append("var")
    runs, st = [], 0
    for p in range(1, n + 1):
        if p == n or kinds[p] != kinds[st]:
            runs.append((st, p - 1, kinds[st], bufs[0][st:p] if kinds[st] == "fixed" else b""))
            st = p
    return runs


def fmt_runs(runs, base=0, limit=12):
    out = []
    for s_, e, k, data in runs[:limit]:
        if k == "fixed":
            asc = "".join(chr(c) if 32 <= c < 127 else "." for c in data[:24])
            label = "fixed %s '%s'" % (hx(data[:12]) + ("..." if len(data) > 12 else ""), asc)
        else:
            label = {"zero": "zero", "var": "varies"}[k]
        out.append("[0x%03x-0x%03x] %s" % (base + s_, base + e, label))
    if len(runs) > limit:
        out.append("... (%d more runs)" % (len(runs) - limit))
    return "; ".join(out)


STR_RE = re.compile(rb"[\x20-\x7e]{6,}")


def norm_str(b):
    return re.sub(rb"[0-9]+", b"#", b).decode("ascii", "replace")


def analyse(recs, args, skipped, truncated):
    L = []
    P = L.append
    spec = {"tool": "rc3_raw_analyze.py", "records": len(recs)}
    if not recs:
        return "No records parsed.\n", spec, [], []
    classify_records(recs)
    t0 = recs[0].t
    span = (recs[-1].t - t0) / 1e9
    acc = [r for r in recs if r.kind == "frame"]
    nosof = [r for r in recs if r.kind == "nosof"]
    badchk = [r for r in recs if r.kind == "badchk"]

    P("# NRF raw-dump analysis\n")
    P("## 1. Capture overview\n")
    P("- records: %d over %.2f s (%.1f reads/s); parse resyncs skipped: %d bytes; truncated tail: %s"
      % (len(recs), span, len(recs) / span if span > 0 else 0, skipped, truncated))
    rl = collections.Counter(r.ret for r in recs)
    cl = collections.Counter(len(r.data) for r in recs)
    P("- read() lengths: %s ; captured bytes per record: %s" % (dict(rl.most_common(5)), dict(cl.most_common(5))))
    if any(len(r.data) < r.ret for r in recs):
        P("- NOTE: captured < read length for some records; rerun with --raw-dump >= the read length (1031) to see the whole buffer.")
    P("- accepted frames (SOF + checksum sum(f[5..19]) OK): %d ; SOF with bad checksum: %d ; no SOF: %d"
      % (len(acc), len(badchk), len(nosof)))
    spec["checksum"] = {"rule": "sum(f[5..19]) & 0xff == f[3]", "accepted": len(acc), "bad": len(badchk), "no_sof": len(nosof)}
    if not acc:
        P("\nNo valid frames; cannot continue.")
        return "\n".join(L) + "\n", spec, [], []

    offs = collections.Counter(r.off for r in acc)
    P("- frame offset in buffer (accepted): %s" % {("0x%x" % k): v for k, v in offs.most_common(5)})
    multi = sum(1 for r in acc if r.valid_extra)
    P("- reads with additional valid-checksum frames elsewhere in the buffer: %d" % multi)
    spec["buffer"] = {"frame_offsets": {str(k): v for k, v in offs.items()}, "reads_with_extra_valid_frames": multi,
                      "read_len": dict(rl.most_common(5))}

    # ---------- grouping ----------
    sigpos = tuple(args.sig_pos) if args.sig_pos else DEFAULT_SIG_POS
    for r in acc:
        r.cls = tuple(r.frame[p] for p in sigpos)
    groups = collections.defaultdict(list)
    for r in acc:
        groups[r.cls].append(r)

    def in_range(r):
        lo, hi = args.axis_min - args.tol, args.axis_max + args.tol
        return all(lo <= v <= hi for v in chan(r.frame))

    gstat = {}
    for sig, rs in groups.items():
        gstat[sig] = (len(rs), sum(1 for r in rs if in_range(r)) / len(rs))
    stick_sigs = {s for s, (n, fr) in gstat.items() if fr >= 0.95 and n >= 3}
    if not stick_sigs:
        dom = max(gstat, key=lambda s: gstat[s][0])
        stick_sigs = {dom}
        P("\nWARNING: no signature group decodes in range; treating the largest group as stick data.")
    dom = max(gstat, key=lambda k: gstat[k][0])
    if dom not in stick_sigs:
        stick_sigs.add(dom)
        P("\nWARNING: the most common signature decodes out of range in %.0f%% of frames; treating it as stick data anyway."
          % (100 - 100 * gstat[dom][1]))
    sticks = [r for r in acc if r.cls in stick_sigs]
    others = [r for r in acc if r.cls not in stick_sigs]
    other_sigs = sorted({r.cls for r in others}, key=lambda s: -gstat[s][0])
    kind_id = {s: "other%d" % i for i, s in enumerate(other_sigs)}
    for r in acc:
        r.kind = "stick" if r.cls in stick_sigs else kind_id[r.cls]

    P("\n## 2. Record types (signature = bytes %s)\n" % list(sigpos))
    P("| type | count | share | rate (/s) | signature | decodes in %d..%d |" % (args.axis_min - args.tol, args.axis_max + args.tol))
    P("|---|---|---|---|---|---|")
    for s in sorted(groups, key=lambda s: -len(groups[s])):
        nm = "stick" if s in stick_sigs else kind_id[s]
        note = ""
        if nm != "stick" and len(groups[s]) < 3:
            dist = min(sum(1 for a, b in zip(s, t_) if a != b) for t_ in stick_sigs)
            note = " RARE (differs from nearest stick signature in %d byte(s): possible corruption)" % dist
        P("| %s | %d | %.3f%% | %.3f | %s | %.0f%% |%s" % (nm, len(groups[s]), 100.0 * len(groups[s]) / len(acc),
                                                          len(groups[s]) / span if span > 0 else 0,
                                                          hx(s), 100 * gstat[s][1], note))
    if len(stick_sigs) > 1:
        P("\nStick data uses %d signature variants; they differ at these signature bytes: %s"
          % (len(stick_sigs), sorted({sigpos[i] for a, b in itertools.combinations(stick_sigs, 2)
                                      for i in range(len(sigpos)) if a[i] != b[i]})))
    spec["types"] = []

    # ---------- timing ----------
    P("\n## 3. Timing\n")
    ts = [r.t for r in acc]
    dts = [(b - a) / 1e6 for a, b in zip(ts, ts[1:])]
    med = pct(dts, 0.5)
    P("- accepted-frame spacing (ms): mean %.3f median %.3f p99 %.3f max %.3f sd %.3f ; overall %.2f frames/s"
      % (mean(dts), med, pct(dts, 0.99), max(dts), sd(dts), (len(acc) - 1) / span if span > 0 else 0))
    big = sorted(((d, i) for i, d in enumerate(dts) if d > 1.8 * med), reverse=True)[:8]
    P("- spacing > 1.8x median: %d (largest: %s)" % (sum(1 for d in dts if d > 1.8 * med),
                                                   ", ".join("%.1fms@frame%d" % (d, i) for d, i in big) or "none"))
    spec["timing"] = {"median_frame_spacing_ms": med, "frames_per_s": (len(acc) - 1) / span if span > 0 else 0}

    # ---------- stick type ----------
    P("\n## 4. Stick records\n")
    ch = [chan(r.frame) for r in sticks]
    P("| axis | min | max | mean | sd |")
    P("|---|---|---|---|---|")
    axis_stats = {}
    for k, (nm, _) in enumerate(AXES):
        v = [c[k] for c in ch]
        axis_stats[nm] = {"min": min(v), "max": max(v), "mean": mean(v), "sd": sd(v)}
        P("| %s | %d | %d | %.1f | %.1f |" % (nm, min(v), max(v), mean(v), sd(v)))
    chg = sum(1 for a, b in zip(sticks, sticks[1:]) if a.frame[8:15] != b.frame[8:15])
    oor = collections.Counter()
    for c in ch:
        for k, (nm, _) in enumerate(AXES):
            if not (args.axis_min - args.tol <= c[k] <= args.axis_max + args.tol):
                oor[nm] += 1
    P("\n- stick frames outside %d..%d on an axis: %s" % (args.axis_min - args.tol, args.axis_max + args.tol,
                                                         dict(oor) if oor else "none"))
    P("- consecutive stick frames whose channel bytes differ: %.1f%% (a low value means the controller repeats samples; "
      "the unique-sample rate is %.1f/s)" % (100.0 * chg / max(1, len(sticks) - 1),
                                              chg / span if span > 0 else 0))
    P("- per-byte table of the stick records (frame offsets):\n")
    P("| byte | role | values |")
    P("|---|---|---|")
    byte_tab = []
    for p in range(FLEN):
        vals = collections.Counter(r.frame[p] for r in sticks)
        role = "checksum" if p == 3 else ("channels" if p in CHAN_BYTES else "")
        if len(vals) == 1:
            desc = "const 0x%02x" % next(iter(vals))
        else:
            desc = "%d distinct, 0x%02x..0x%02x" % (len(vals), min(vals), max(vals))
            if len(vals) <= 6:
                desc += " {" + ", ".join("%02x:%d" % kv for kv in sorted(vals.items())) + "}"
        P("| %d | %s | %s |" % (p, role, desc))
        byte_tab.append({"pos": p, "role": role, "distinct": len(vals),
                         "const": (next(iter(vals)) if len(vals) == 1 else None)})
    st_rs = region_profile([r.data[:r.off] for r in sticks if r.off == offs.most_common(1)[0][0]])
    st_rs = [x for x in st_rs]
    sm = [r for r in sticks if r.off == offs.most_common(1)[0][0] and len(r.data) == cl.most_common(1)[0][0]]
    P("\n- buffer before frame: %s" % (fmt_runs(st_rs, 0) or "none"))
    P("- buffer after frame: %s" % (fmt_runs(region_profile([r.data[r.off + FLEN:] for r in sm]), offs.most_common(1)[0][0] + FLEN) or "none"))
    spec["types"].append({"name": "stick", "signature": {"positions": list(sigpos), "variants": [list(s) for s in sorted(stick_sigs)]},
                          "count": len(sticks), "rate_hz": len(sticks) / span if span > 0 else 0,
                          "channel_fields": {nm: {"payload_bit": b, "bits": 11, "lsb_first": True} for nm, b in AXES},
                          "observed_ranges": axis_stats, "bytes": byte_tab})

    # ---------- other types ----------
    P("\n## 5. Non-stick (other) records\n")
    other_rows, strings_by_kind = [], {}
    if not others:
        P("None found: every accepted frame decodes as stick data.")
    idx_in_acc = {id(r): i for i, r in enumerate(acc)}
    for sig in other_sigs:
        rs = groups[sig]
        nm = kind_id[sig]
        P("### %s  (%d records, signature %s)\n" % (nm, len(rs), hx(sig)))
        tt = [r.t for r in rs]
        iv = [(b - a) / 1e9 for a, b in zip(tt, tt[1:])]
        fi = [b.i - a.i for a, b in zip(rs, rs[1:])]
        if iv:
            P("- period: mean %.4f s, min %.4f, max %.4f, sd %.5f ; every %s reads (%s)"
              % (mean(iv), min(iv), max(iv), sd(iv), pct(fi, 0.5), "exactly constant" if len(set(fi)) == 1 else
                 "min %d max %d" % (min(fi), max(fi))))
        P("- offsets in buffer: %s ; read lengths: %s" % (dict(collections.Counter(r.off for r in rs)),
                                                           dict(collections.Counter(r.ret for r in rs))))
        P("- checksum rule sum(f[5..19]): %d/%d OK ; rule sum(f[4..19]): %d/%d OK"
          % (len(rs), len(rs), sum(1 for r in rs if chk_b(r.frame) == r.frame[3]), len(rs)))
        decode_ok = sum(1 for r in rs if in_range(r))
        P("- if decoded as sticks: %d/%d land inside the valid range ; first decode: %s" % (decode_ok, len(rs), dict(zip([a for a, _ in AXES], chan(rs[0].frame)))))
        P("\n| byte | const/varies | values / range | varying bits mask |")
        P("|---|---|---|---|")
        bytes_spec, var_pos = [], []
        for p in range(FLEN):
            vals = collections.Counter(r.frame[p] for r in rs)
            if p == 3:
                P("| 3 | checksum | | |")
                bytes_spec.append({"pos": 3, "kind": "checksum"})
                continue
            if len(vals) == 1:
                v = next(iter(vals))
                P("| %d | const | 0x%02x | |" % (p, v))
                bytes_spec.append({"pos": p, "kind": "const", "value": v})
            else:
                first = rs[0].frame[p]
                mask = 0
                for r in rs:
                    mask |= r.frame[p] ^ first
                P("| %d | VARIES | %d distinct, %d..%d | 0x%02x |" % (p, len(vals), min(vals), max(vals), mask))
                bytes_spec.append({"pos": p, "kind": "var", "min": min(vals), "max": max(vals), "distinct": len(vals), "bit_mask": mask})
                var_pos.append(p)
        P("")
        findings = []
        for p in var_pos:
            ser = [r.frame[p] for r in rs]
            dl = [b - a for a, b in zip(ser, ser[1:])]
            inc = sum(1 for d in dl if d > 0)
            dec = sum(1 for d in dl if d < 0)
            P("- byte %d series (first 40): %s" % (p, ser[:40]))
            if dl:
                P("  deltas: +%d / -%d / 0:%d, mean %.1f, sd %.1f -> %s" % (
                    inc, dec, len(dl) - inc - dec, mean(dl), sd(dl),
                    "monotonic counter-like" if (inc == len(dl) or dec == len(dl)) else
                    ("wraps like a counter" if inc and dec and max(dl) > 128 and min(dl) < -128 and abs(mean(dl)) < 5 else "non-monotonic / measurement-like")))
            if len(rs) >= 8:
                prev_t = t0
                means = []
                for r in rs:
                    seg = [chan(x.frame) for x in sticks if prev_t < x.t <= r.t]
                    means.append([mean([c[k] for c in seg]) if seg else float("nan") for k in range(5)])
                    prev_t = r.t
                for k, (an, _) in enumerate(AXES):
                    xs = [(ser[i], means[i][k]) for i in range(len(rs)) if not math.isnan(means[i][k])]
                    rr = pearson([x for x, _ in xs], [y for _, y in xs])
                    if not math.isnan(rr) and abs(rr) > 0.6:
                        findings.append("byte %d correlates with mean %s of the preceding period (r=%.2f)" % (p, an, rr))
            else:
                P("  (too few records for correlation: %d)" % len(rs))
        for a, b in zip(var_pos, var_pos[1:]):
            if b == a + 1:
                v16 = [r.frame[a] | (r.frame[b] << 8) for r in rs]
                P("- bytes %d..%d as u16 LE: %d..%d" % (a, b, min(v16), max(v16)))
        for f_ in findings:
            P("- FINDING: " + f_)
        # stick continuity across this record
        gaps, jumps = [], []
        for r in rs:
            j = idx_in_acc[id(r)]
            pv = next((acc[q] for q in range(j - 1, -1, -1) if acc[q].kind == "stick"), None)
            nx = next((acc[q] for q in range(j + 1, len(acc)) if acc[q].kind == "stick"), None)
            if pv and nx:
                gaps.append((nx.t - pv.t) / 1e6)
                a, b = chan(pv.frame), chan(nx.frame)
                jumps.append(max(abs(x - y) for x, y in zip(a, b)))
        if gaps:
            P("- stick data around it: previous->next stick spacing median %.2f ms (normal spacing %.2f ms => %s); "
              "largest axis change across the record: median %d, max %d counts"
              % (pct(gaps, .5), med, "takes the place of one stick sample" if pct(gaps, .5) > 1.6 * med else "extra record between samples", pct(jumps, .5), max(jumps)))
        ctx = [r.data[r.off + FLEN:] for r in rs]
        ml = min((len(c) for c in ctx), default=0)
        if ml:
            P("- bytes after the frame, same read: %s" % fmt_runs(region_profile([c[:ml] for c in ctx]), rs[0].off + FLEN, 14))
        strs = collections.Counter()
        for r in rs:
            for s_ in {norm_str(m) for m in STR_RE.findall(r.data)}:
                strs[s_] += 1
        sstr = collections.Counter()
        for r in sticks:
            for s_ in {norm_str(m) for m in STR_RE.findall(r.data)}:
                sstr[s_] += 1
        strings_by_kind[nm] = strs
        for s_, c in strs.most_common(4):
            P("- ASCII in buffer: %r in %d/%d of these records and %d/%d of stick reads" % (s_, c, len(rs), sstr.get(s_, 0), len(sticks)))
        P("")
        spec["types"].append({"name": nm, "signature": {"positions": list(sigpos), "values": list(sig)}, "count": len(rs),
                              "period_s": mean(iv) if iv else None, "period_frames": pct(fi, .5) if fi else None,
                              "replaces_one_stick_sample": bool(gaps and pct(gaps, .5) > 1.6 * med),
                              "bytes": bytes_spec, "variable_bytes": var_pos, "findings": findings})
        for r in rs:
            other_rows.append([nm, r.i, r.t, r.t - t0, hex(r.off), r.ret, hx(r.frame), " ".join("%02x" % r.data[x] for x in range(r.off + FLEN, min(len(r.data), r.off + FLEN + 24)))])

    # ---------- reads without a valid frame ----------
    P("## 6. Reads without an accepted frame\n")
    nrows = []
    if nosof or badchk:
        iv = [(b.t - a.t) / 1e9 for a, b in zip(nosof, nosof[1:])]
        zero = sum(1 for r in nosof if not any(r.data))
        P("- no-SOF reads: %d (%d entirely zero), spacing mean %.2f s ; bad-checksum reads: %d"
          % (len(nosof), zero, mean(iv) if iv else 0, len(badchk)))
        for r in nosof:
            nrows.append(["nosof", r.i, r.t, r.ret, hx(r.data[:32]), "zero" if not any(r.data) else "data"])
        for r in badchk:
            nrows.append(["badchk", r.i, r.t, r.ret, hx(r.frame), ""])
            P("  bad checksum rec %d: frame %s (stored 0x%02x calc 0x%02x)" % (r.i, hx(r.frame), r.frame[3], chk_a(r.frame)))
            if len(badchk) > 12:
                break
        nz = [r for r in nosof if any(r.data)]
        if nz:
            P("- non-zero no-SOF reads (first 3): " + " | ".join(hx(r.data[:32]) for r in nz[:3]))
    else:
        P("None.")
    spec["unframed_reads"] = {"no_sof": len(nosof), "bad_checksum": len(badchk)}

    # ---------- classification rule evaluation ----------
    P("\n## 7. Which rule separates the types\n")
    spec["rules"] = {}
    if others:
        P("Single bytes (signature positions) and whether their values overlap between stick and other records:\n")
        P("| byte | stick values | other values | separates |")
        P("|---|---|---|---|")
        for p in SIG_CANDIDATES:
            sv = sorted({r.frame[p] for r in sticks})
            ov = sorted({r.frame[p] for r in others})
            sep = not (set(sv) & set(ov))
            P("| %d | %s | %s | %s |" % (p, ["%02x" % v for v in sv][:8], ["%02x" % v for v in ov][:8], "YES" if sep else "no"))
        mins = []
        for n in (1, 2, 3):
            for comb in itertools.combinations(SIG_CANDIDATES, n):
                a = {tuple(r.frame[p] for p in comb) for r in sticks}
                b = {tuple(r.frame[p] for p in comb) for r in others}
                if not (a & b):
                    mins.append((comb, sorted(a)[:3]))
            if mins:
                break
        P("\nSmallest byte sets that separate every stick record from every other record: %s"
          % ("; ".join("bytes %s (stick values %s)" % (list(c), [" ".join("%02x" % x for x in v) for v in a]) for c, a in mins[:4]) or "none up to 3 bytes"))
        spec["rules"]["minimal_separating_byte_sets"] = [list(c) for c, _ in mins[:6]]
        P("\n| rule | stick kept | stick lost | other wrongly kept as stick | other rejected |")
        P("|---|---|---|---|---|")

        def score(name, fn):
            tp = sum(1 for r in sticks if fn(r))
            fp = sum(1 for r in others if fn(r))
            P("| %s | %d | %d | %d | %d |" % (name, tp, len(sticks) - tp, fp, len(others) - fp))
            spec["rules"][name] = {"stick_kept": tp, "stick_lost": len(sticks) - tp, "other_kept": fp, "other_rejected": len(others) - fp}
        score("checksum only", lambda r: True)
        score("all 5 axes in valid range", in_range)
        score("exact signature (all variants)", lambda r: r.cls in stick_sigs)
        if mins:
            comb = mins[0][0]
            sv = {tuple(r.frame[p] for p in comb) for r in sticks}
            score("bytes %s in stick set" % list(comb), lambda r: tuple(r.frame[p] for p in comb) in sv)
    else:
        P("No other records, nothing to separate.")

    # ---------- handling spec ----------
    P("\n## 8. Collector handling spec\n")
    P("1. Locate the frame as today (offset 0, then 0x20, then scan) and verify sum(f[5..19]) == f[3]. Keep counting failures.")
    P("2. Classify the accepted 20-byte frame by signature bytes %s:" % list(sigpos))
    for s in sorted(stick_sigs):
        P("   - %s  -> stick record: decode the five 11-bit channels, emit the channel-value frame." % hx(s))
    for s in other_sigs:
        v = [t for t in spec["types"] if t["name"] == kind_id[s]][0]
        P("   - %s  -> %s: do NOT decode as sticks; emit an 'other' frame (t_ns, kind, raw 20 bytes, varying bytes %s); expected every %s s."
          % (hx(s), kind_id[s], v["variable_bytes"], ("%.3f" % v["period_s"]) if v["period_s"] else "n/a"))
    P("   - any other signature -> kind 'unknown': emit raw bytes, count, rate-limit logging; never decode as sticks.")
    P("3. Keep the in-range check (%d..%d, tol %d) on stick records as a second line of defence." % (args.axis_min, args.axis_max, args.tol))
    P("4. Consumers (rc3_input) hold the last stick values when an 'other' or rejected record arrives; do not treat it as a zero/centre sample.")
    P("5. Reads with no accepted frame (%d no-SOF, %d bad checksum here) are counted and ignored." % (len(nosof), len(badchk)))
    spec["handling"] = {"locate": "offset 0, then 0x20, then scan for 96 14", "verify": "sum(f[5..19]) & 0xff == f[3]",
                        "classify_by_positions": list(sigpos), "unknown_policy": "emit raw, count, rate-limit, never decode as sticks",
                        "range_check": {"min": args.axis_min, "max": args.axis_max, "tol": args.tol},
                        "emit_other_schema": {"t_ns": "u64", "type": "other", "kind": "name", "raw": "20 bytes hex",
                                              "vars": "values of the variable bytes"}}
    return "\n".join(L) + "\n", spec, other_rows, nrows


def build_synthetic(path, seconds=40, seed=7):
    import random
    rnd = random.Random(seed)
    out = bytearray()
    t = 1_000_000_000
    cur = [1024, 1024, 364, 1024, 694]
    nrec = int(seconds * 200)
    for k in range(nrec):
        t += 5_000_000 + rnd.randint(-120_000, 120_000)
        buf = bytearray(1031)
        if k % 200 == 20:
            f = bytearray([0x96, 0x14, 0, 0, 2, 2, 0, 1, 0x91, 0x90, rnd.randint(7, 52), 0, 0, 0, 0, 0, 0x1C, 0xEE, 0x2A, 0])
        elif k % 313 == 5:
            out += struct.pack("<QII", t, 1031, 1031) + bytes(1031)
            continue
        else:
            for i in range(5):
                cur[i] = max(364, min(1684, cur[i] + (rnd.randint(-6, 6) if k % 3 else 0)))
            moving = k > nrec // 2
            f = bytearray(20)
            f[0], f[1], f[4], f[5], f[16], f[18], f[19] = 0x96, 0x14, 1 if moving and k % 7 == 0 else 0, 2, 0x0C, 0x0C, 0x08
            for (nm, b), v in zip(AXES, cur):
                for i in range(11):
                    if (v >> i) & 1:
                        f[4 + (b + i) // 8] |= 1 << ((b + i) % 8)
        f[3] = sum(f[5:20]) & 0xFF
        if k == 777:
            f[3] ^= 0x55
        buf[0x20:0x34] = f
        s = b"i\xad\x65" + bytes([0x6F + k % 3]) + b"\x14\x00" + bytes([7 + k % 3]) + b"sync time local:%d" % (k // 200)
        buf[0x34:0x34 + len(s)] = s
        out += struct.pack("<QII", t, 1031, 1031) + bytes(buf)
    open(path, "wb").write(bytes(out))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path", nargs="?", default=None, help="raw dump file, or - for stdin")
    ap.add_argument("--out-dir", default=None)
    ap.add_argument("--axis-min", type=int, default=364)
    ap.add_argument("--axis-max", type=int, default=1684)
    ap.add_argument("--tol", type=int, default=20, help="margin around the valid axis range for classification")
    ap.add_argument("--sig-pos", type=lambda s: [int(x) for x in s.split(",")], default=None,
                    help="comma list of frame byte positions that form the type signature")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    path = args.path
    if args.selftest:
        path = os.path.join(args.out_dir or ".", "synthetic.raw")
        os.makedirs(args.out_dir or ".", exist_ok=True)
        build_synthetic(path)
    if not path:
        ap.error("need a raw dump path or --selftest")
    recs, skipped, trunc = load(path)
    report, spec, orows, nrows = analyse(recs, args, skipped, trunc)
    sys.stdout.write(report)
    if args.out_dir:
        os.makedirs(args.out_dir, exist_ok=True)
        open(os.path.join(args.out_dir, "report.md"), "w").write(report)
        json.dump(spec, open(os.path.join(args.out_dir, "spec.json"), "w"), indent=2, default=str)
        with open(os.path.join(args.out_dir, "other_frames.csv"), "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["kind", "record", "t_ns", "t_rel_ns", "frame_off", "ret_len", "frame_hex", "next24_hex"])
            w.writerows(orows)
        with open(os.path.join(args.out_dir, "nosof_reads.csv"), "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["kind", "record", "t_ns", "ret_len", "first32_hex", "content"])
            w.writerows(nrows)


if __name__ == "__main__":
    main()
