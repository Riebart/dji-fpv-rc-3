import argparse
import json
import sys

SLOT_SIZE = 0x1000
FRAME_OFFSET = 0x20
FRAME_LEN = 0x14


def bits_lsb(buf: bytes, start: int, width: int) -> int:
    val = 0
    for i in range(width):
        pos = start + i
        if (buf[pos >> 3] >> (pos & 7)) & 1:
            val |= 1 << i
    return val


def is_other0(frame: bytes) -> bool:
    """Non-channel record sharing the 0x96 0x14 envelope (about once per second).

    Same signature as rc3_input/rc3_nrf_frame.h: it must never be reported as channel data.
    """
    return (
        frame[4] == 0x02
        and frame[7] == 0x01
        and frame[16] == 0x1C
        and frame[17] == 0xEE
    )


def decode_rc_frame(frame: bytes, slot_idx: int, source: str) -> dict:
    checksum_calc = sum(frame[4:]) & 0xFF
    checksum_ok = checksum_calc == frame[3]
    payload = frame[4:20]
    sw = frame[19]


    return {
        "src": source,
        "seq": slot_idx,
        "slot": slot_idx,
        "chk_ok": checksum_ok,
        "roll": bits_lsb(payload, 32, 11),
        "pitch": bits_lsb(payload, 43, 11),
        "throttle": bits_lsb(payload, 54, 11),
        "yaw": bits_lsb(payload, 65, 11),
        "wheel": bits_lsb(payload, 76, 11),
        "r_3pos_raw": frame[18] & 0x0C,
        "r_shoulder": int(bool(sw & 0x01)),
        "l_3pos": (sw & 0x0C) >> 2,
        "l_shoulder": int(bool(sw & 0x10)),
    }


def decode_file(path: str, strict_chk: bool = False, emit_bad_chk: bool = False):
    with open(path, "rb") as f:
        data = f.read()

    skipped_other0 = 0
    total_slots = len(data) // SLOT_SIZE
    for slot_idx in range(total_slots):
        slot = data[slot_idx * SLOT_SIZE : (slot_idx + 1) * SLOT_SIZE]
        if FRAME_OFFSET + FRAME_LEN > len(slot):
            continue
        frame = slot[FRAME_OFFSET : FRAME_OFFSET + FRAME_LEN]
        if len(frame) != FRAME_LEN or frame[0] != 0x96 or frame[1] != FRAME_LEN:
            continue

        if is_other0(frame):
            skipped_other0 += 1
            continue

        record = decode_rc_frame(frame, slot_idx, path)
        if not record["chk_ok"]:
            if strict_chk:
                continue
            if not emit_bad_chk:
                record["dropped_reason"] = "chk_mismatch"

        sys.stdout.write(json.dumps(record, separators=(",", ":")) + "\n")

    if skipped_other0:
        sys.stderr.write(f"decoder.py: skipped {skipped_other0} non-channel other0 record(s) in {path}\n")


def main():
    ap = argparse.ArgumentParser(description="Decode 0x96 0x14 RC frames to compact JSONL.")
    ap.add_argument("files", nargs="+", help="Binary .bin captures from /dev/slave_nrf52810_rx")
    ap.add_argument("--strict-chk", action="store_true", help="Skip frames with checksum mismatch")
    ap.add_argument("--include-bad-chk", action="store_true", help="Emit bad checksum frames without warning tag")
    args = ap.parse_args()

    for path in args.files:
        decode_file(path, strict_chk=args.strict_chk, emit_bad_chk=args.include_bad_chk)


if __name__ == "__main__":
    main()
