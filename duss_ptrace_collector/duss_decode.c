#include "duss_tap.h"
#include "anomaly.h"

static uint16_t extract_u11_lsb(const uint8_t *p, size_t len, int bitstart) {
    uint16_t v = 0;
    for (int i = 0; i < 11; i++) {
        int bp = bitstart + i;
        size_t byte_idx = (size_t)(bp / 8);
        int bit_idx = bp % 8;
        if (byte_idx < len) {
            v |= (uint16_t)(((p[byte_idx] >> bit_idx) & 1u) << i);
        }
    }
    return v;
}

void parse_duss_rc_datagram(const uint8_t *buf, size_t len,
                            bool quiet, stats_t *stats,
                            out_ring_t *out_ring, uint64_t t_ns) {
    if (len < DUSS_UPLINK_LEN) {
        stats->non_rc_datagrams++;
        return;
    }
    if (buf[0] != DUSS_MAGIC_0 || buf[1] != DUSS_MAGIC_1 ||
        buf[2] != DUSS_MAGIC_2 || buf[3] != DUSS_MAGIC_3 ||
        buf[6] != 0x00 || buf[7] != DUSS_CLASS_RC ||
        buf[8] != DUSS_SENDER_LO || buf[9] != DUSS_SENDER_HI) {
        stats->non_rc_datagrams++;
        return;
    }

    uint8_t seq = buf[12];
    uint8_t gap = stats_record_msg(stats, t_ns, seq, true);

    if (stats->anom) anomaly_on_duss_frame(stats->anom, buf, len, t_ns);

    if (!quiet) {
        decoded_frame_t f;
        f.t_ns     = t_ns;
        f.seq      = seq;
        f.roll     = extract_u11_lsb(buf, len, BIT_ROLL);
        f.pitch    = extract_u11_lsb(buf, len, BIT_PITCH);
        f.throttle = extract_u11_lsb(buf, len, BIT_THROTTLE);
        f.yaw      = extract_u11_lsb(buf, len, BIT_YAW);
        f.wheel    = extract_u11_lsb(buf, len, BIT_WHEEL);
        f.sw2      = buf[34];
        f.sw1      = (uint8_t)(buf[36] & 0x0c);
        f.seq_gap  = gap;
        out_ring_try_push(out_ring, &f);
    }
}

void parse_nrf_read_buffer(const uint8_t *buf, size_t len,
                           bool quiet, stats_t *stats,
                           out_ring_t *out_ring, uint64_t t_ns) {
    const uint8_t *frame = NULL;
    if (len >= NRF_FRAME_LEN &&
        buf[0] == NRF_FRAME_SOF &&
        buf[1] == NRF_FRAME_LEN) {
        frame = buf;
    } else if (len >= NRF_SLOT_OFFSET + NRF_FRAME_LEN &&
               buf[NRF_SLOT_OFFSET] == NRF_FRAME_SOF &&
               buf[NRF_SLOT_OFFSET + 1] == NRF_FRAME_LEN) {
        frame = buf + NRF_SLOT_OFFSET;
    } else {
        for (size_t i = 0; i + NRF_FRAME_LEN <= len; i++) {
            if (buf[i] == NRF_FRAME_SOF && buf[i + 1] == NRF_FRAME_LEN) {
                frame = buf + i;
                break;
            }
        }
    }

    if (!frame) {
        stats->non_rc_datagrams++;
        if (stats->anom) anomaly_on_reject(stats->anom, buf, len, ANOM_NO_OFF, "no-SOF", t_ns);
        return;
    }

    /* Additive checksum: sum(frame[5..19]) & 0xFF == frame[3] (frame[4] is excluded) */
    uint8_t sum = 0;
    for (int i = 5; i < NRF_FRAME_LEN; i++) {
        sum = (uint8_t)(sum + frame[i]);
    }
    if (sum != frame[3]) {
        stats->non_rc_datagrams++;
        if (stats->anom) {
            anomaly_on_reject(stats->anom, buf, len, (size_t)(frame - buf), "bad-checksum", t_ns);
        }
        return;
    }

    const uint8_t *payload = frame + 4;
    stats_record_msg(stats, t_ns, 0, false);

    if (stats->anom) anomaly_on_nrf_frame(stats->anom, buf, len, (size_t)(frame - buf), t_ns);

    if (!quiet) {
        decoded_frame_t f;
        f.t_ns     = t_ns;
        f.seq      = (uint8_t)(stats->count & 0xffu);
        f.roll     = extract_u11_lsb(payload, 16, NRF_BIT_ROLL);
        f.pitch    = extract_u11_lsb(payload, 16, NRF_BIT_PITCH);
        f.throttle = extract_u11_lsb(payload, 16, NRF_BIT_THROTTLE);
        f.yaw      = extract_u11_lsb(payload, 16, NRF_BIT_YAW);
        f.wheel    = extract_u11_lsb(payload, 16, NRF_BIT_WHEEL);
        /* Raw switch bytes from /dev/slave_nrf52810_rx: frame[18] & frame[19] */
        f.sw2      = frame[18];
        f.sw1      = frame[19];
        f.seq_gap  = 0;
        out_ring_try_push(out_ring, &f);
    }
}
