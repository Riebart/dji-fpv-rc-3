import gzip, struct, sys
from collections import Counter

path = sys.argv[1]
data = gzip.open(path, "rb").read() if path.endswith(".gz") else open(path, "rb").read()

pos = 0
ret_lens = Counter()
sof_offsets = Counter()
chk_ok = chk_bad = 0
samples_bad = []

while pos + 16 <= len(data):
    t_ns, ret_len, copy_len = struct.unpack_from("<QII", data, pos)
    pos += 16
    buf = data[pos : pos + copy_len]
    pos += copy_len
    ret_lens[ret_len] += 1

    idx = buf.find(b"\x96\x14")
    sof_offsets[idx] += 1
    if idx != -1 and idx + 20 <= len(buf):
        f = buf[idx : idx + 20]
        s = sum(f[4:20]) & 0xFF
        if s == f[3]:
            chk_ok += 1
        else:
            chk_bad += 1
            if len(samples_bad) < 5:
                samples_bad.append((ret_len, idx, f.hex(), s, f[3]))

print("ret_lens:", ret_lens.most_common(10))
print("0x96 0x14 offsets:", sof_offsets.most_common(10))
print(f"checksum: ok={chk_ok} bad={chk_bad}")
for item in samples_bad:
    print("bad sample (ret_len, idx, hex, calc_sum, frame3):", item)
