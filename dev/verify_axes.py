import struct
from find_bitpacked_axes import extract_96_14_payloads, bits_to_int_lsb

CHANS = [("ch_a(32:43)", 32), ("ch_b(43:54)", 43), ("ch_c(54:65)", 54), ("ch_d(65:76)", 65)]
for path in ["roll.bin", "pitch.bin", "throttle.bin", "yaw.bin"]:
    ps = extract_96_14_payloads(path, require_chk=True)
    row = []
    for name, start in CHANS:
        vals = [bits_to_int_lsb(p, start, 11) for p in ps]
        row.append(f"{name}={min(vals)}..{max(vals)}(u{len(set(vals))})")
    print(f"{path:14s} " + "  ".join(row))
