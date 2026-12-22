#ifndef ANOMALY_H
#define ANOMALY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/*
 * Spurious-frame watcher.  Flags frames where roll, pitch and wheel all jump
 * far from their held values at the same time, then classifies the event by
 * looking at the next few frames (TRANSIENT spike vs persistent STEP) and
 * prints everything that could help reject or repair such frames.
 */

#define ANOM_NO_OFF       ((size_t)-1)
#define ANOM_RAW_MAX      64
#define ANOM_FRAME_MAX    64
#define ANOM_REJ_HIST     8
#define ANOM_REJ_BYTES    32
#define ANOM_SETTLE_MAX   8
#define ANOM_NRF_FRAME    20
#define ANOM_AXES         5   /* roll, pitch, throttle, yaw, wheel */

enum {
    ANOM_R_INVARIANT = 0,  /* a byte that never changed while learning, changed */
    ANOM_R_PRIOR_REJECT,   /* a read was rejected (bad checksum / no SOF) since the last good frame */
    ANOM_R_RETLEN,         /* read() return length differs from the usual one */
    ANOM_R_MULTI_SOF,      /* more than one 0x96 0x14 candidate in the captured buffer */
    ANOM_R_OFFSET,         /* frame found at a different buffer offset than usual */
    ANOM_R_DT,             /* inter-arrival time far from the running average */
    ANOM_R_COUNT
};

typedef enum {
    ANOM_CLASS_TRANSIENT = 0,
    ANOM_CLASS_STEP,
    ANOM_CLASS_OTHER,
    ANOM_CLASS_UNRESOLVED
} anom_class_t;

typedef struct {
    uint64_t t_ns;
    uint8_t  data[ANOM_REJ_BYTES];
    uint32_t len;
    uint32_t ret_len;
    const char *reason;
    bool     decoded;
    uint16_t v[ANOM_AXES];
    uint8_t  chk_stored;
    uint8_t  chk5;
} anom_reject_t;

typedef struct {
    uint64_t idx;
    uint64_t t_ns;
    uint64_t dt_ns;
    bool     is_nrf;
    uint16_t pre[ANOM_AXES];
    uint16_t cur[ANOM_AXES];
    uint32_t axes_over;
    uint8_t  raw[ANOM_RAW_MAX];
    uint32_t raw_len;
    uint32_t frame_off;
    uint32_t frame_len;
    uint32_t sof_cands;
    uint32_t ret_len;
    uint8_t  prev_frame[ANOM_FRAME_MAX];
    uint32_t prev_frame_len;
    uint8_t  chk_stored, chk5, chk4;
    uint32_t flags;
    uint32_t inv_bytes;
    uint32_t ham_total, ham_nonchan;
    uint64_t rejects_before;
    uint32_t post_n;
    uint16_t post[ANOM_SETTLE_MAX][ANOM_AXES];
    anom_reject_t rej[ANOM_REJ_HIST];
    uint32_t rej_n;
} anom_event_t;

struct anomaly {
    bool     enabled;
    FILE    *out;

    /* configuration */
    uint16_t jump_thresh;     /* counts a channel must move to count as "sudden" */
    uint16_t settle_thresh;   /* counts within which two samples are "the same" */
    uint8_t  min_axes;        /* how many of roll/pitch/wheel must jump (1..3) */
    uint32_t settle_frames;   /* frames to watch after an event (<= ANOM_SETTLE_MAX) */
    uint32_t learn_frames;    /* clean frames used to learn constant bytes */

    /* held state */
    bool     have_prev;
    uint16_t base[ANOM_AXES];
    uint64_t prev_t_ns;
    uint64_t frame_idx;
    uint8_t  prev_frame[ANOM_FRAME_MAX];
    uint32_t prev_frame_len;
    double   ema_dt_ns;

    /* learned structure (NRF 20-byte frame) */
    uint32_t learned;
    bool     inv_ready;
    uint8_t  seen_or[ANOM_NRF_FRAME];
    uint8_t  seen_and[ANOM_NRF_FRAME];
    uint32_t ret_val, ret_cnt;
    size_t   off_ref;
    bool     have_off_ref;
    uint32_t cur_ret;

    /* reject history */
    anom_reject_t rej[ANOM_REJ_HIST];
    uint32_t rej_head;
    uint64_t rej_total, rej_bad_chk, rej_no_sof;
    uint64_t rej_since_good;

    /* pending event under observation */
    bool          pending;
    anom_event_t  ev;

    /* statistics */
    uint64_t frames_total;
    uint64_t frames_normal;
    uint64_t events, ev_transient, ev_step, ev_other, ev_unresolved;
    uint64_t ev_flag[ANOM_R_COUNT];
    uint64_t normal_flag[ANOM_R_COUNT];
};
typedef struct anomaly anomaly_t;

void anomaly_init(anomaly_t *a, FILE *out);
void anomaly_configure(anomaly_t *a, uint16_t jump, uint8_t min_axes, uint32_t settle_frames);
void anomaly_note_read(anomaly_t *a, uint32_t ret_len);
void anomaly_on_reject(anomaly_t *a, const uint8_t *buf, size_t len, size_t frame_off,
                       const char *reason, uint64_t t_ns);
void anomaly_on_nrf_frame(anomaly_t *a, const uint8_t *buf, size_t len, size_t frame_off,
                          uint64_t t_ns);
void anomaly_on_duss_frame(anomaly_t *a, const uint8_t *buf, size_t len, uint64_t t_ns);
void anomaly_flush(anomaly_t *a);
void anomaly_print_summary(const anomaly_t *a);

#endif
