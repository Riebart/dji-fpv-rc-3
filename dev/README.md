# `/dev` Reverse-Engineering & Verification Scripts

Scripts used to locate, validate, and isolate bitfields in `0x96 0x14` RC 3 captures from `/dev/slave_nrf52810_rx`.

## Scripts

- **`find_bitpacked_axes.py`**
  Scans valid `0x96 0x14` frames in a `.bin` capture for candidate LSB-first and MSB-first bitfields (widths, ranges, spans, unique counts, net travel) to propose stick and wheel locations.
- **`verify_axes.py`**
  Evaluates fixed candidate 11-bit LSB-first windows (`32:43`, `43:54`, `54:65`, `65:76`) across multiple captures simultaneously to verify diagonal sweep isolation and cross-axis bleed.
- **`analyze_frame.py`**
  Summarizes frame lengths, byte-2 values, and checksum validity counts, and prints deduplicated state transitions for switch captures (e.g., `-t 3pos_flip_l.bin`).
- **`verify_wheel_yaw_packing.py`**
  Prints per-bit toggle histograms around the Yaw/Wheel seam (`60..95`), checks boundary correlation against Yaw regimes, and scores Wheel bitfield hypotheses for isolation.

## Typical Workflows

```sh
# 1. Discover candidate axes in a single capture
python3 find_bitpacked_axes.py data/wheel.bin

# 2. Cross-check stick isolation across captures
python3 verify_axes.py throttle.bin yaw.bin roll.bin pitch.bin

# 3. Inspect switch transitions and checksum health
python3 analyze_frame.py -t 3pos_flip_l.bin

# 4. Verify Yaw/Wheel boundary and toggle activity
python3 verify_wheel_yaw_packing.py data/wheel_yaw_crosstalk.bin --wheel data/wheel.bin --yaw data/yaw.bin
```