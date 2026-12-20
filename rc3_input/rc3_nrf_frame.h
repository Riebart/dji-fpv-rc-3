#ifndef RC3_NRF_FRAME_H
#define RC3_NRF_FRAME_H

/*
 * Shared classifier for the 20-byte 0x96 0x14 frames read from /dev/slave_nrf52810_rx.
 *
 * Two different records share this envelope AND a valid checksum:
 *   - stick records: five 11-bit channels (roll, pitch, throttle, yaw, wheel) + switch bytes,
 *     about 199 per second;
 *   - "other0": a non-channel record that replaces one stick sample about once per second.
 *     Decoded as sticks it reads roll~145 and throttle/yaw/wheel 0, which is what caused random
 *     weapon switches and sudden backwards/left movement.
 * Anything that hands out channel values must ask rc3_nrf_classify() first.
 *
 * Header-only (static inline) so the embeddable module and the host tools share one definition.
 * Keep the constants in sync with duss_ptrace_collector/duss_tap.h (NRF_OTHER0_*, NRF_STICK_*).
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RC3_NRF_SOF        0x96
#define RC3_NRF_LEN        0x14

/* 11-bit LSB-first bit offsets inside the 16-byte payload frame[4..19] */
#define RC3_NRF_BIT_ROLL     32
#define RC3_NRF_BIT_PITCH    43
#define RC3_NRF_BIT_THROTTLE 54
#define RC3_NRF_BIT_YAW      65
#define RC3_NRF_BIT_WHEEL    76

/* "other0" signature: all four bytes must match (observed in every record of a 120 s capture) */
#define RC3_NRF_OTHER0_B4    0x02
#define RC3_NRF_OTHER0_B7    0x01
#define RC3_NRF_OTHER0_B16   0x1c
#define RC3_NRF_OTHER0_B17   0xee

/* All five channels (including the wheel) ran 364..1684 in a 120 s capture; +/-20 margin */
#define RC3_NRF_AXIS_MIN     344
#define RC3_NRF_AXIS_MAX     1704

typedef enum {
    RC3_REC_NONE    = 0,  /* no frame / bad checksum */
    RC3_REC_STICK   = 1,  /* channel values */
    RC3_REC_OTHER   = 2,  /* known non-channel record (other0) */
    RC3_REC_UNKNOWN = 3   /* checksum-valid frame that is neither */
} rc3_rec_t;

static inline uint16_t rc3_nrf_u11(const uint8_t *frame, int payload_bit) {
    uint16_t v = 0;
    for (int i = 0; i < 11; i++) {
        int bp = payload_bit + i;
        v |= (uint16_t)((((unsigned)frame[4 + bp / 8] >> (bp % 8)) & 1u) << i);
    }
    return v;
}

/* Additive checksum: sum(frame[5..19]) & 0xff == frame[3] (frame[4] is excluded) */
static inline bool rc3_nrf_checksum_ok(const uint8_t *frame) {
    uint8_t sum = 0;
    for (int i = 5; i < RC3_NRF_LEN; i++) sum = (uint8_t)(sum + frame[i]);
    return sum == frame[3];
}

static inline bool rc3_nrf_is_other0(const uint8_t *frame) {
    return frame[4] == RC3_NRF_OTHER0_B4 && frame[7] == RC3_NRF_OTHER0_B7 &&
           frame[16] == RC3_NRF_OTHER0_B16 && frame[17] == RC3_NRF_OTHER0_B17;
}

/*
 * Classify a checksum-valid 20-byte frame and (optionally) return the five raw 11-bit values
 * (roll, pitch, throttle, yaw, wheel).  The values are filled for every record type, but only
 * RC3_REC_STICK means they are channel data.
 */
static inline rc3_rec_t rc3_nrf_classify(const uint8_t *frame, uint16_t ch[5]) {
    uint16_t v[5];
    v[0] = rc3_nrf_u11(frame, RC3_NRF_BIT_ROLL);
    v[1] = rc3_nrf_u11(frame, RC3_NRF_BIT_PITCH);
    v[2] = rc3_nrf_u11(frame, RC3_NRF_BIT_THROTTLE);
    v[3] = rc3_nrf_u11(frame, RC3_NRF_BIT_YAW);
    v[4] = rc3_nrf_u11(frame, RC3_NRF_BIT_WHEEL);
    if (ch) {
        for (int i = 0; i < 5; i++) ch[i] = v[i];
    }
    if (rc3_nrf_is_other0(frame)) return RC3_REC_OTHER;
    for (int i = 0; i < 5; i++) {
        if (v[i] < RC3_NRF_AXIS_MIN || v[i] > RC3_NRF_AXIS_MAX) return RC3_REC_UNKNOWN;
    }
    return RC3_REC_STICK;
}

#ifdef __cplusplus
}
#endif

#endif /* RC3_NRF_FRAME_H */
