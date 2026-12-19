#!/usr/bin/env python3
import argparse
import glob
import json
import lzma
import os
import struct
import subprocess
import sys
import time
from pathlib import Path

STRUCT_FMT = "<QIIIII6B6x"
STRUCT_SIZE = struct.calcsize(STRUCT_FMT)
FIELDS = [
    "roll",
    "pitch",
    "throttle",
    "yaw",
    "wheel",
    "r_3pos_raw",
    "r_shoulder",
    "l_3pos",
    "l_shoulder",
    "chk_ok",
]
CHANNEL_FIELDS = [
    "roll",
    "pitch",
    "throttle",
    "yaw",
    "wheel",
    "r_3pos_raw",
    "r_shoulder",
    "l_3pos",
    "l_shoulder",
]


def log_progress(msg: str, quiet: bool = False, err: bool = False) -> None:
    if quiet and not err:
        return
    ts = time.strftime("%H:%M:%S")
    stream = sys.stderr if err else sys.stdout
    print(f"[{ts}] {msg}", file=stream, flush=True)


def parse_reader_text(text: str) -> list[dict]:
    rows = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = {}
        for tok in line.split():
            k, v = tok.split("=", 1)
            if v.startswith("0x"):
                parts[k] = int(v, 16)
            elif v in ("True", "False"):
                parts[k] = 1 if v == "True" else 0
            else:
                parts[k] = int(v, 10)
        rows.append(
            {
                "seq": parts["seq"],
                "chk_ok": bool(parts["chk"]),
                "roll": parts["R"],
                "pitch": parts["P"],
                "throttle": parts["T"],
                "yaw": parts["Y"],
                "wheel": parts["W"],
                "r_3pos_raw": parts["r3"],
                "r_shoulder": parts["rs"],
                "l_3pos": parts["l3"],
                "l_shoulder": parts["ls"],
            }
        )
    return rows


def parse_py_decoder_jsonl(text: str) -> list[dict]:
    rows = []
    for seq, line in enumerate(text.splitlines()):
        line = line.strip()
        if not line:
            continue
        rec = json.loads(line)
        rows.append(
            {
                "seq": seq,
                "chk_ok": bool(rec["chk_ok"]),
                "roll": int(rec["roll"]),
                "pitch": int(rec["pitch"]),
                "throttle": int(rec["throttle"]),
                "yaw": int(rec["yaw"]),
                "wheel": int(rec["wheel"]),
                "r_3pos_raw": int(rec["r_3pos_raw"]),
                "r_shoulder": int(rec["r_shoulder"]),
                "l_3pos": int(rec["l_3pos"]),
                "l_shoulder": int(rec["l_shoulder"]),
            }
        )
    return rows


def parse_c_decoder_jsonl(text: str) -> list[dict]:
    rows = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        rec = json.loads(line)
        rows.append(
            {
                "seq": int(rec["seq"]),
                "chk_ok": bool(rec["chk_ok"]),
                "roll": int(rec["roll"]),
                "pitch": int(rec["pitch"]),
                "throttle": int(rec["throttle"]),
                "yaw": int(rec["yaw"]),
                "wheel": int(rec["wheel"]),
                "r_3pos_raw": int(rec["r_3pos_raw"]),
                "r_shoulder": int(rec["r_shoulder"]),
                "l_3pos": int(rec["l_3pos"]),
                "l_shoulder": int(rec["l_shoulder"]),
            }
        )
    return rows


def parse_c_decoder_bin(raw: bytes) -> list[dict]:
    if len(raw) % STRUCT_SIZE != 0:
        raise AssertionError(f"Binary output length {len(raw)} not multiple of {STRUCT_SIZE}")
    rows = []
    count = len(raw) // STRUCT_SIZE
    for i in range(count):
        chunk = raw[i * STRUCT_SIZE : (i + 1) * STRUCT_SIZE]
        seq, roll, pitch, throttle, yaw, wheel, r3, rs, l3, ls, chk_ok, _res0 = struct.unpack(
            STRUCT_FMT, chunk
        )
        rows.append(
            {
                "seq": seq,
                "chk_ok": bool(chk_ok),
                "roll": roll,
                "pitch": pitch,
                "throttle": throttle,
                "yaw": yaw,
                "wheel": wheel,
                "r_3pos_raw": r3,
                "r_shoulder": rs,
                "l_3pos": l3,
                "l_shoulder": ls,
            }
        )
    return rows


def normalize_payloads(rows: list[dict]) -> list[tuple]:
    return [tuple(r[f] for f in FIELDS) for r in rows]


def compute_channel_stats(rows: list[dict]) -> dict[str, dict[str, int]]:
    stats = {}
    for ch in CHANNEL_FIELDS:
        vals = [int(r[ch]) for r in rows]
        if not vals:
            stats[ch] = {"min": 0, "max": 0, "span": 0, "unique": 0}
        else:
            lo, hi = min(vals), max(vals)
            stats[ch] = {"min": lo, "max": hi, "span": hi - lo, "unique": len(set(vals))}
    return stats


def verify_channel_mapping(
    xz_name: str,
    rows: list[dict],
    mapping_cfg: dict | None,
) -> tuple[bool, list[str], dict[str, dict[str, int]]]:
    stats = compute_channel_stats(rows)
    if not mapping_cfg:
        return True, [f"no mapping entry for {xz_name}"], stats

    captures = mapping_cfg.get("captures", {})
    entry = captures.get(xz_name)
    if not entry:
        return True, [f"no capture rule for {xz_name}"], stats

    expected = entry.get("expected_active", [])
    if not expected:
        return True, [], stats

    strict = bool(entry.get("strict", True))
    require_all = bool(entry.get("require_all", True))
    min_unique = int(entry.get("min_unique", mapping_cfg.get("default_min_unique", 2)))
    min_span = int(entry.get("min_span", mapping_cfg.get("default_min_span", 1)))

    active = [
        ch
        for ch in CHANNEL_FIELDS
        if stats[ch]["unique"] >= min_unique and stats[ch]["span"] >= min_span
    ]
    missing = [ch for ch in expected if ch not in active]
    notes = []
    if entry.get("notes"):
        notes.append(entry["notes"])

    ok = True
    if require_all and missing:
        ok = False
        notes.append(f"missing expected active channel(s): {missing} (active={active})")
    elif not require_all and not any(ch in active for ch in expected):
        ok = False
        notes.append(f"none of expected channels active: {expected} (active={active})")

    if not strict and not ok:
        notes.append("non-strict mapping rule; recorded as warning")
        return True, notes, stats
    return ok, notes, stats


def run_cmd(
    cmd: list[str],
    stdin_bytes: bytes | None = None,
    timeout: float = 15.0,
) -> subprocess.CompletedProcess:
    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE if stdin_bytes is not None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        out, err = proc.communicate(input=stdin_bytes, timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
        err = (err or b"") + f"\nTIMEOUT after {timeout}s".encode("utf-8")
        return subprocess.CompletedProcess(cmd, 124, out, err)
    return subprocess.CompletedProcess(cmd, proc.returncode, out, err)


def main() -> int:
    ap = argparse.ArgumentParser(description="Cross-validate all RC decoders and readers on ./dev/data/*.xz")
    ap.add_argument("--data-xz-dir", default="./dev/data")
    ap.add_argument("--decomp-dir", default="build/decomp")
    ap.add_argument("--out-dir", default="build/out")
    ap.add_argument("--channel-map", default="test/channel_map.json", help="JSON filename-to-channel map")
    ap.add_argument("--c-decoder", default="build/bin/gfsk_rc_decode")
    ap.add_argument("--c-reader", default="build/bin/reader")
    ap.add_argument("--py-decoder", default="decoder.py")
    ap.add_argument("--py-reader", default="read_rc.py")
    ap.add_argument("--allow-empty", action="store_true", help="Do not fail if no .xz files exist")
    ap.add_argument("--skip-channel-check", action="store_true", help="Skip filename-to-channel assertions")
    ap.add_argument("-q", "--quiet", action="store_true", help="Suppress step-by-step progress logs")
    args = ap.parse_args()

    mapping_cfg = None
    if not args.skip_channel_check:
        map_path = Path(args.channel_map)
        if map_path.exists():
            mapping_cfg = json.loads(map_path.read_text(encoding="utf-8"))
        else:
            log_progress(f"WARN: channel map not found at {map_path}; skipping mapping checks", quiet=args.quiet)

    suite_start = time.monotonic()
    xz_paths = sorted(glob.glob(os.path.join(args.data_xz_dir, "*.xz")))
    if not xz_paths:
        msg = f"No .xz files found in {args.data_xz_dir}"
        if args.allow_empty:
            log_progress(f"SKIP: {msg}", quiet=False)
            return 0
        log_progress(f"FAIL: {msg}", quiet=args.quiet, err=True)
        return 1

    log_progress(
        f"Starting cross-validation on {len(xz_paths)} .xz file(s) from {args.data_xz_dir} "
        f"(STRUCT_FMT={STRUCT_FMT}, STRUCT_SIZE={STRUCT_SIZE}B)",
        quiet=args.quiet,
    )

    decomp_dir = Path(args.decomp_dir)
    out_dir = Path(args.out_dir)
    decomp_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)

    failures = 0
    total_files = len(xz_paths)
    total_frames = 0

    for idx, xz_path in enumerate(xz_paths, start=1):
        file_start = time.monotonic()
        xz_name = Path(xz_path).name
        stem = Path(xz_path).stem
        bin_path = decomp_dir / (stem if stem.endswith(".bin") else f"{stem}.bin")

        log_progress(f"[{idx}/{total_files}] Decompressing {xz_path} -> {bin_path}", quiet=args.quiet)
        try:
            with lzma.open(xz_path, "rb") as f_in:
                raw_bin = f_in.read()
        except Exception as exc:
            log_progress(f"[{idx}/{total_files}] FAIL: xz decompress error on {xz_path}: {exc}", quiet=args.quiet, err=True)
            failures += 1
            continue
        bin_path.write_bytes(raw_bin)

        if len(raw_bin) == 0:
            log_progress(f"[{idx}/{total_files}] FAIL: {xz_path} decompressed to 0 bytes", quiet=args.quiet, err=True)
            failures += 1
            continue

        log_progress(f"[{idx}/{total_files}] Decompressed {len(raw_bin)} bytes; running decoders...", quiet=args.quiet)

        py_dec_res = run_cmd([sys.executable, args.py_decoder, "--include-bad-chk", str(bin_path)])
        py_dec_jsonl = None
        py_rows = None
        if py_dec_res.returncode != 0:
            log_progress(
                f"[{idx}/{total_files}] FAIL: py_decoder failed on {bin_path}: {py_dec_res.stderr.decode(errors='replace').strip()}",
                quiet=args.quiet,
                err=True,
            )
            failures += 1
        else:
            py_dec_jsonl = py_dec_res.stdout.decode("utf-8")
            py_rows = parse_py_decoder_jsonl(py_dec_jsonl)
            (out_dir / f"{bin_path.stem}.py_dec.jsonl").write_text(py_dec_jsonl, encoding="utf-8")

        c_dec_j_res = run_cmd([args.c_decoder, "-j", "-b", "-t", "50", str(bin_path)])
        c_dec_j_stdout = None
        c_j_rows = None
        if c_dec_j_res.returncode != 0:
            log_progress(
                f"[{idx}/{total_files}] FAIL: c_decoder -j -b failed on {bin_path}: {c_dec_j_res.stderr.decode(errors='replace').strip()}",
                quiet=args.quiet,
                err=True,
            )
            failures += 1
        else:
            c_dec_j_stdout = c_dec_j_res.stdout
            c_j_rows = parse_c_decoder_jsonl(c_dec_j_stdout.decode("utf-8"))
            (out_dir / f"{bin_path.stem}.c_dec.jsonl").write_text(c_dec_j_stdout.decode("utf-8"), encoding="utf-8")

        c_dec_b_res = run_cmd([args.c_decoder, "-b", "-t", "50", str(bin_path)])
        c_b_raw = None
        c_b_rows = None
        if c_dec_b_res.returncode != 0:
            log_progress(
                f"[{idx}/{total_files}] FAIL: c_decoder -b failed on {bin_path}: {c_dec_b_res.stderr.decode(errors='replace').strip()}",
                quiet=args.quiet,
                err=True,
            )
            failures += 1
        else:
            c_b_raw = c_dec_b_res.stdout
            c_b_rows = parse_c_decoder_bin(c_b_raw)
            (out_dir / f"{bin_path.stem}.c_dec.bin").write_bytes(c_b_raw)

        log_progress(
            f"[{idx}/{total_files}] Decoded counts: "
            f"py={len(py_rows) if py_rows is not None else 'ERR'}, "
            f"c_json={len(c_j_rows) if c_j_rows is not None else 'ERR'}, "
            f"c_bin={len(c_b_rows) if c_b_rows is not None else 'ERR'}",
            quiet=args.quiet,
        )

        reader_specs = []
        if py_dec_jsonl is not None:
            reader_specs.append(("py_reader_json_from_py_dec", [sys.executable, args.py_reader, "--json"], py_dec_jsonl.encode("utf-8")))
        if c_dec_j_stdout is not None:
            reader_specs.append(("py_reader_json_from_c_dec", [sys.executable, args.py_reader, "--json"], c_dec_j_stdout))
        if c_b_raw is not None:
            reader_specs.append(("py_reader_bin_from_c_dec", [sys.executable, args.py_reader], c_b_raw))
            reader_specs.append(("c_reader_bin_from_c_dec", [args.c_reader], c_b_raw))

        log_progress(f"[{idx}/{total_files}] Running readers across JSONL and binary streams...", quiet=args.quiet)
        parsed_readers = {}
        file_ok = (py_rows is not None and c_j_rows is not None and c_b_rows is not None)
        for name, cmd, stdin_data in reader_specs:
            res = run_cmd(cmd, stdin_data)
            if res.returncode != 0:
                log_progress(
                    f"[{idx}/{total_files}] FAIL: {name} on {bin_path}: {res.stderr.decode(errors='replace').strip()}",
                    quiet=args.quiet,
                    err=True,
                )
                failures += 1
                file_ok = False
            else:
                parsed_readers[name] = parse_reader_text(res.stdout.decode("utf-8"))

        available_payloads = {
            k: normalize_payloads(v)
            for k, v in (("py", py_rows), ("c_json", c_j_rows), ("c_bin", c_b_rows))
            if v is not None
        }
        payload_items = list(available_payloads.items())
        if len(payload_items) > 1:
            ref_name, ref_payloads = payload_items[0]
            mismatches = [
                f"{name}({len(vals)})"
                for name, vals in payload_items[1:]
                if vals != ref_payloads
            ]
            if mismatches:
                summary = f"{ref_name}({len(ref_payloads)}) vs " + ", ".join(mismatches)
                log_progress(
                    f"[{idx}/{total_files}] FAIL: decoder payload mismatch on {bin_path} ({summary})",
                    quiet=args.quiet,
                    err=True,
                )
                failures += 1
                file_ok = False

        upstream_map = {
            "py_reader_json_from_py_dec": available_payloads.get("py"),
            "py_reader_json_from_c_dec": available_payloads.get("c_json"),
            "py_reader_bin_from_c_dec": available_payloads.get("c_bin"),
            "c_reader_bin_from_c_dec": available_payloads.get("c_bin"),
        }
        for name, rows in parsed_readers.items():
            expected = upstream_map.get(name)
            got = normalize_payloads(rows)
            if expected is not None and got != expected:
                log_progress(
                    f"[{idx}/{total_files}] FAIL: reader mismatch for {name} on {bin_path} "
                    f"(got={len(got)}, expected={len(expected)})",
                    quiet=args.quiet,
                    err=True,
                )
                failures += 1
                file_ok = False

        ref_rows = py_rows or c_j_rows or c_b_rows
        if ref_rows is not None and mapping_cfg is not None:
            map_ok, map_notes, stats = verify_channel_mapping(xz_name, ref_rows, mapping_cfg)
            active_summary = ", ".join(
                f"{ch}[{s['min']}..{s['max']},u={s['unique']}]"
                for ch, s in stats.items()
                if s["unique"] > 1
            ) or "none"
            if map_notes:
                log_progress(
                    f"[{idx}/{total_files}] MAP {'OK' if map_ok else 'FAIL'} ({xz_name}): "
                    f"{'; '.join(map_notes)} | changed={active_summary}",
                    quiet=args.quiet,
                    err=not map_ok,
                )
            if not map_ok:
                failures += 1
                file_ok = False

        elapsed = time.monotonic() - file_start
        if file_ok and ref_rows is not None:
            total_frames += len(ref_rows)
            log_progress(
                f"[{idx}/{total_files}] PASS: {xz_name} ({len(ref_rows)} frames, {elapsed:.2f}s)",
                quiet=False,
            )

    suite_elapsed = time.monotonic() - suite_start
    if failures:
        log_progress(
            f"SUMMARY: {total_files - failures}/{total_files} files passed, {failures} failed "
            f"({total_frames} frames validated in {suite_elapsed:.2f}s)",
            quiet=False,
            err=True,
        )
        return 1

    log_progress(
        f"SUMMARY: {total_files}/{total_files} files passed full cross-validation "
        f"({total_frames} frames validated in {suite_elapsed:.2f}s)",
        quiet=False,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
