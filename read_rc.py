import argparse
import json
import struct
import sys

# Matches rc_frame_out_t layout on LP64/ILP32 GCC ABI (40 bytes):
# <Q (seq), 5I (roll, pitch, throttle, yaw, wheel), 6B (r_3pos_raw, r_shoulder, l_3pos, l_shoulder, chk_ok, reserved[0]), 6x (reserved[1..5] + tail pad)
STRUCT_FMT = "<QIIIII6B6x"
STRUCT_SIZE = struct.calcsize(STRUCT_FMT)


def read_json_stream():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        rec = json.loads(line)
        seq = rec.get("seq", rec.get("slot", -1))
        chk = int(bool(rec["chk_ok"]))
        print(
            f"seq={seq} chk={chk} "
            f"R={rec['roll']} P={rec['pitch']} T={rec['throttle']} Y={rec['yaw']} W={rec['wheel']} "
            f"r3=0x{rec['r_3pos_raw']:02x} rs={rec['r_shoulder']} l3={rec['l_3pos']} ls={rec['l_shoulder']}"
        )


def read_bin_stream():
    buf = bytearray()
    stdin_buf = sys.stdin.buffer
    while True:
        chunk = stdin_buf.read(STRUCT_SIZE * 16)
        if not chunk:
            break
        buf.extend(chunk)
        while len(buf) >= STRUCT_SIZE:
            raw = bytes(buf[:STRUCT_SIZE])
            del buf[:STRUCT_SIZE]
            seq, roll, pitch, throttle, yaw, wheel, r3, rs, l3, ls, chk_ok, _res0 = struct.unpack(STRUCT_FMT, raw)
            print(
                f"seq={seq} chk={chk_ok} "
                f"R={roll} P={pitch} T={throttle} Y={yaw} W={wheel} "
                f"r3=0x{r3:02x} rs={rs} l3={l3} ls={ls}"
            )


def main():
    ap = argparse.ArgumentParser(description="Consume gfsk_rc_decode output.")
    ap.add_argument("-j", "--json", action="store_true", help="Read JSONL (-j) instead of binary struct")
    args = ap.parse_args()
    if args.json:
        read_json_stream()
    else:
        read_bin_stream()


if __name__ == "__main__":
    main()
