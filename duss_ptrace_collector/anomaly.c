#include "anomaly.h"
#include "duss_tap.h"

#include <inttypes.h>
#include <string.h>

static const int TRIG_AXES[3] = { 0, 1, 4 };  /* roll, pitch, wheel */
static const char *AX_NAME[ANOM_AXES] = { "R", "P", "T", "Y", "W" };
static const char *RULE_NAME[ANOM_R_COUNT] = {
    "invariant-byte-changed", "prior-rejected-read", "read-length-differs",
    "multiple-SOF-candidates", "frame-offset-differs", "arrival-time-odd"
};

/* Bits of the 20-byte NRF frame that legitimately vary: checksum, channel bits
 * 32..86 of the payload (frame bytes 8..14), and the two switch bytes. */
static const uint8_t NRF_VARIES[ANOM_NRF_FRAME] = {
    0, 0, 0, 0xFF, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F, 0, 0, 0, 0xFF, 0xFF
};

static uint16_t u11(const uint8_t *p, size_t len, int bitstart) {
    uint16_t v = 0;
    for (int i = 0; i < 11; i++) {
        int bp = bitstart + i;
        size_t b = (size_t)(bp / 8);
        if (b < len) v |= (uint16_t)(((p[b] >> (bp % 8)) & 1u) << i);
    }
    return v;
}

static uint8_t sum_range(const uint8_t *f, int from, int to) {
    uint8_t s = 0;
    for (int i = from; i < to; i++) s = (uint8_t)(s + f[i]);
    return s;
}

static unsigned popcnt8(uint8_t x) {
    unsigned n = 0;
    while (x) { n += x & 1u; x >>= 1; }
    return n;
}

static void hexdump(FILE *o, const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) fprintf(o, "%02x%s", p[i], i + 1 < n ? " " : "");
}

void anomaly_init(anomaly_t *a, FILE *out) {
    memset(a, 0, sizeof(*a));
    a->enabled = true;
    a->out = out ? out : stderr;
    a->jump_thresh = 200;
    a->settle_thresh = 120;
    a->min_axes = 3;
    a->settle_frames = 3;
    a->learn_frames = 256;
    memset(a->seen_and, 0xFF, sizeof(a->seen_and));
}

void anomaly_configure(anomaly_t *a, uint16_t jump, uint8_t min_axes, uint32_t settle_frames) {
    if (jump > 0) a->jump_thresh = jump;
    if (min_axes >= 1 && min_axes <= 3) a->min_axes = min_axes;
    if (settle_frames >= 1 && settle_frames <= ANOM_SETTLE_MAX) a->settle_frames = settle_frames;
}

void anomaly_note_read(anomaly_t *a, uint32_t ret_len) {
    if (a) a->cur_ret = ret_len;
}

void anomaly_on_reject(anomaly_t *a, const uint8_t *buf, size_t len, size_t frame_off,
                       const char *reason, uint64_t t_ns) {
    if (!a || !a->enabled) return;
    anom_reject_t *r = &a->rej[a->rej_head % ANOM_REJ_HIST];
    a->rej_head++;
    memset(r, 0, sizeof(*r));
    r->t_ns = t_ns;
    r->reason = reason;
    r->ret_len = a->cur_ret;
    r->len = (uint32_t)(len < ANOM_REJ_BYTES ? len : ANOM_REJ_BYTES);
    memcpy(r->data, buf, r->len);
    if (frame_off != ANOM_NO_OFF && frame_off + ANOM_NRF_FRAME <= len) {
        const uint8_t *f = buf + frame_off;
        r->decoded = true;
        r->chk_stored = f[3];
        r->chk5 = sum_range(f, 5, ANOM_NRF_FRAME);
        r->v[0] = u11(f + 4, 16, NRF_BIT_ROLL);
        r->v[1] = u11(f + 4, 16, NRF_BIT_PITCH);
        r->v[2] = u11(f + 4, 16, NRF_BIT_THROTTLE);
        r->v[3] = u11(f + 4, 16, NRF_BIT_YAW);
        r->v[4] = u11(f + 4, 16, NRF_BIT_WHEEL);
        a->rej_bad_chk++;
    } else {
        a->rej_no_sof++;
    }
    a->rej_total++;
    a->rej_since_good++;
}

static bool near_axes(const uint16_t *x, const uint16_t *y, uint16_t thr) {
    for (int i = 0; i < 3; i++) {
        int ax = TRIG_AXES[i];
        int d = (int)x[ax] - (int)y[ax];
        if (d < 0) d = -d;
        if (d > (int)thr) return false;
    }
    return true;
}

static const char *class_name(anom_class_t c) {
    switch (c) {
    case ANOM_CLASS_TRANSIENT: return "TRANSIENT (values returned to the held ones)";
    case ANOM_CLASS_STEP:      return "STEP (new values persisted)";
    case ANOM_CLASS_OTHER:     return "OTHER (values kept changing)";
    default:                   return "UNRESOLVED (capture ended first)";
    }
}

static void print_event(anomaly_t *a, anom_class_t cls) {
    FILE *o = a->out;
    const anom_event_t *e = &a->ev;

    fprintf(o, "[anomaly #%" PRIu64 "] %s frame_idx=%" PRIu64 " t_ns=%" PRIu64
               " dt=%.3fms class=%s\n",
            a->events, e->is_nrf ? "NRF" : "DUSS", e->idx, e->t_ns,
            (double)e->dt_ns / 1e6, class_name(cls));
    fprintf(o, "  held : ");
    for (int i = 0; i < ANOM_AXES; i++) fprintf(o, "%s=%u ", AX_NAME[i], e->pre[i]);
    fprintf(o, "\n  frame: ");
    for (int i = 0; i < ANOM_AXES; i++) {
        int d = (int)e->cur[i] - (int)e->pre[i];
        fprintf(o, "%s=%u(%+d)%s ", AX_NAME[i], e->cur[i], d,
                (e->axes_over >> i) & 1u ? "*" : "");
    }
    fprintf(o, "  (* = moved >= %u)\n", a->jump_thresh);

    if (e->is_nrf) {
        fprintf(o, "  checksum: stored=0x%02x calc(5..19)=0x%02x %s | calc(4..19)=0x%02x\n",
                e->chk_stored, e->chk5, e->chk_stored == e->chk5 ? "OK" : "MISMATCH", e->chk4);
        fprintf(o, "  buffer: ret_len=%u captured=%u frame_off=%u sof_candidates=%u\n",
                e->ret_len, e->raw_len, e->frame_off, e->sof_cands);
        fprintf(o, "  frame : ");
        hexdump(o, e->raw + e->frame_off, e->frame_len);
        fprintf(o, "\n  prev  : ");
        hexdump(o, e->prev_frame, e->prev_frame_len);
        fprintf(o, "\n  tail  : ");
        size_t tail = e->frame_off + e->frame_len;
        if (tail < e->raw_len) hexdump(o, e->raw + tail, e->raw_len - tail > 24 ? 24 : e->raw_len - tail);
        else fprintf(o, "(none captured)");
        fprintf(o, "\n  head  : ");
        if (e->frame_off > 0) hexdump(o, e->raw, e->frame_off > 24 ? 24 : e->frame_off);
        else fprintf(o, "(frame at start of buffer)");
        fprintf(o, "\n  hamming vs prev frame: total=%u non-channel=%u\n", e->ham_total, e->ham_nonchan);
        fprintf(o, "  invariant bytes changed:");
        if (e->inv_bytes == 0) fprintf(o, " none");
        for (int i = 0; i < ANOM_NRF_FRAME; i++) {
            if ((e->inv_bytes >> i) & 1u) {
                fprintf(o, " [%d]=0x%02x (learned or=0x%02x and=0x%02x)", i, e->raw[e->frame_off + (uint32_t)i],
                        a->seen_or[i], a->seen_and[i]);
            }
        }
        fprintf(o, "\n");
    } else {
        fprintf(o, "  datagram: len=%u ", e->raw_len);
        hexdump(o, e->raw, e->raw_len);
        fprintf(o, "\n");
    }

    fprintf(o, "  suspicion flags:");
    if (e->flags == 0) fprintf(o, " none");
    for (int r = 0; r < ANOM_R_COUNT; r++) {
        if ((e->flags >> r) & 1u) fprintf(o, " %s", RULE_NAME[r]);
    }
    fprintf(o, "\n");

    fprintf(o, "  rejected reads since previous good frame: %" PRIu64 "\n", e->rejects_before);
    uint32_t shown = e->rej_n;
    for (uint32_t i = 0; i < shown; i++) {
        const anom_reject_t *r = &e->rej[i];
        fprintf(o, "    %+.3fms %s ret_len=%u", ((double)r->t_ns - (double)e->t_ns) / 1e6,
                r->reason, r->ret_len);
        if (r->decoded) {
            fprintf(o, " chk stored=0x%02x calc=0x%02x", r->chk_stored, r->chk5);
            for (int k = 0; k < ANOM_AXES; k++) fprintf(o, " %s=%u", AX_NAME[k], r->v[k]);
        }
        fprintf(o, " bytes=");
        hexdump(o, r->data, r->len > 16 ? 16 : r->len);
        fprintf(o, "\n");
    }

    fprintf(o, "  next %u frame(s):", e->post_n);
    for (uint32_t i = 0; i < e->post_n; i++) {
        fprintf(o, " [R=%u P=%u W=%u]", e->post[i][0], e->post[i][1], e->post[i][4]);
    }
    fprintf(o, "\n");
    fflush(o);
}

static void resolve(anomaly_t *a, anom_class_t cls) {
    switch (cls) {
    case ANOM_CLASS_TRANSIENT: a->ev_transient++; break;
    case ANOM_CLASS_STEP:      a->ev_step++; break;
    case ANOM_CLASS_OTHER:     a->ev_other++; break;
    default:                   a->ev_unresolved++; break;
    }
    print_event(a, cls);
    a->pending = false;
}

typedef struct {
    bool     is_nrf;
    uint16_t v[ANOM_AXES];
    const uint8_t *raw;
    uint32_t raw_len;
    const uint8_t *frame;
    uint32_t frame_off;
    uint32_t frame_len;
    uint32_t sof_cands;
    uint64_t t_ns;
    uint32_t flags;
    uint32_t inv_bytes;
} frame_ctx_t;

static void handle_frame(anomaly_t *a, const frame_ctx_t *c) {
    a->frames_total++;
    uint64_t dt = (a->have_prev && c->t_ns > a->prev_t_ns) ? c->t_ns - a->prev_t_ns : 0;
    uint32_t flags = c->flags;

    if (a->ema_dt_ns > 0.0 && dt > 0 && a->frames_total > 16 &&
        ((double)dt < a->ema_dt_ns * 0.3 || (double)dt > a->ema_dt_ns * 2.5)) {
        flags |= 1u << ANOM_R_DT;
    }
    if (dt > 0) a->ema_dt_ns = a->ema_dt_ns > 0.0 ? a->ema_dt_ns * 0.95 + (double)dt * 0.05 : (double)dt;

    if (a->pending) {
        anom_event_t *e = &a->ev;
        if (e->post_n < ANOM_SETTLE_MAX) {
            memcpy(e->post[e->post_n], c->v, sizeof(c->v));
            e->post_n++;
        }
        memcpy(a->base, c->v, sizeof(a->base));
        if (near_axes(c->v, e->pre, a->settle_thresh)) {
            resolve(a, ANOM_CLASS_TRANSIENT);
        } else if (e->post_n >= a->settle_frames) {
            bool all_cur = true;
            for (uint32_t i = 0; i < e->post_n; i++) {
                if (!near_axes(e->post[i], e->cur, a->settle_thresh)) { all_cur = false; break; }
            }
            resolve(a, all_cur ? ANOM_CLASS_STEP : ANOM_CLASS_OTHER);
        }
        a->prev_t_ns = c->t_ns;
        a->frame_idx++;
        a->rej_since_good = 0;
        a->prev_frame_len = c->frame_len > ANOM_FRAME_MAX ? ANOM_FRAME_MAX : c->frame_len;
        memcpy(a->prev_frame, c->frame, a->prev_frame_len);
        return;
    }

    uint32_t axes_over = 0, n_over = 0;
    if (a->have_prev) {
        for (int i = 0; i < 3; i++) {
            int ax = TRIG_AXES[i];
            int d = (int)c->v[ax] - (int)a->base[ax];
            if (d < 0) d = -d;
            if (d >= (int)a->jump_thresh) { axes_over |= 1u << ax; n_over++; }
        }
    }
    bool trigger = a->have_prev && n_over >= a->min_axes;

    if (trigger) {
        a->events++;
        for (int r = 0; r < ANOM_R_COUNT; r++) if ((flags >> r) & 1u) a->ev_flag[r]++;
        anom_event_t *e = &a->ev;
        memset(e, 0, sizeof(*e));
        e->idx = a->frame_idx;
        e->t_ns = c->t_ns;
        e->dt_ns = dt;
        e->is_nrf = c->is_nrf;
        memcpy(e->pre, a->base, sizeof(e->pre));
        memcpy(e->cur, c->v, sizeof(e->cur));
        e->axes_over = axes_over;
        e->raw_len = c->raw_len > ANOM_RAW_MAX ? ANOM_RAW_MAX : c->raw_len;
        memcpy(e->raw, c->raw, e->raw_len);
        e->frame_off = c->frame_off;
        e->frame_len = c->frame_len;
        if (e->frame_off + e->frame_len > e->raw_len) {
            e->frame_len = e->raw_len > e->frame_off ? e->raw_len - e->frame_off : 0;
        }
        e->sof_cands = c->sof_cands;
        e->ret_len = a->cur_ret;
        e->prev_frame_len = a->prev_frame_len;
        memcpy(e->prev_frame, a->prev_frame, sizeof(e->prev_frame));
        e->flags = flags;
        e->inv_bytes = c->inv_bytes;
        e->rejects_before = a->rej_since_good;
        if (c->is_nrf && c->frame_len >= ANOM_NRF_FRAME) {
            e->chk_stored = c->frame[3];
            e->chk5 = sum_range(c->frame, 5, ANOM_NRF_FRAME);
            e->chk4 = sum_range(c->frame, 4, ANOM_NRF_FRAME);
            if (a->prev_frame_len >= ANOM_NRF_FRAME) {
                for (int i = 0; i < ANOM_NRF_FRAME; i++) {
                    if (i == 3) continue;
                    uint8_t x = (uint8_t)(c->frame[i] ^ a->prev_frame[i]);
                    e->ham_total += popcnt8(x);
                    e->ham_nonchan += popcnt8((uint8_t)(x & (uint8_t)~NRF_VARIES[i]));
                }
            }
        }
        uint32_t n = a->rej_head < ANOM_REJ_HIST ? a->rej_head : ANOM_REJ_HIST;
        if (n > 4) n = 4;
        for (uint32_t i = 0; i < n; i++) {
            e->rej[i] = a->rej[(a->rej_head - 1 - i) % ANOM_REJ_HIST];
        }
        e->rej_n = n;
        a->pending = true;
    } else {
        a->frames_normal++;
        for (int r = 0; r < ANOM_R_COUNT; r++) if ((flags >> r) & 1u) a->normal_flag[r]++;
        memcpy(a->base, c->v, sizeof(a->base));
        if (c->is_nrf && c->frame_len >= ANOM_NRF_FRAME && a->learned < a->learn_frames) {
            for (int i = 0; i < ANOM_NRF_FRAME; i++) {
                a->seen_or[i] |= c->frame[i];
                a->seen_and[i] &= c->frame[i];
            }
            if (++a->learned == a->learn_frames) a->inv_ready = true;
        }
    }

    a->have_prev = true;
    a->prev_t_ns = c->t_ns;
    a->frame_idx++;
    a->rej_since_good = 0;
    a->prev_frame_len = c->frame_len > ANOM_FRAME_MAX ? ANOM_FRAME_MAX : c->frame_len;
    memcpy(a->prev_frame, c->frame, a->prev_frame_len);
}

void anomaly_on_nrf_frame(anomaly_t *a, const uint8_t *buf, size_t len, size_t frame_off,
                          uint64_t t_ns) {
    if (!a || !a->enabled || frame_off + ANOM_NRF_FRAME > len) return;
    const uint8_t *f = buf + frame_off;
    frame_ctx_t c;
    memset(&c, 0, sizeof(c));
    c.is_nrf = true;
    c.v[0] = u11(f + 4, 16, NRF_BIT_ROLL);
    c.v[1] = u11(f + 4, 16, NRF_BIT_PITCH);
    c.v[2] = u11(f + 4, 16, NRF_BIT_THROTTLE);
    c.v[3] = u11(f + 4, 16, NRF_BIT_YAW);
    c.v[4] = u11(f + 4, 16, NRF_BIT_WHEEL);
    c.raw = buf;
    c.raw_len = (uint32_t)len;
    c.frame = f;
    c.frame_off = (uint32_t)frame_off;
    c.frame_len = ANOM_NRF_FRAME;
    c.t_ns = t_ns;

    for (size_t i = 0; i + ANOM_NRF_FRAME <= len; i++) {
        if (buf[i] == NRF_FRAME_SOF && buf[i + 1] == NRF_FRAME_LEN) c.sof_cands++;
    }

    uint32_t flags = 0;
    if (a->inv_ready) {
        for (int i = 0; i < ANOM_NRF_FRAME; i++) {
            uint8_t b = f[i];
            uint8_t bad = (uint8_t)((b & (uint8_t)~a->seen_or[i]) | ((uint8_t)~b & a->seen_and[i]));
            if (bad & (uint8_t)~NRF_VARIES[i]) c.inv_bytes |= 1u << i;
        }
        if (c.inv_bytes) flags |= 1u << ANOM_R_INVARIANT;
    }
    if (a->rej_since_good > 0) flags |= 1u << ANOM_R_PRIOR_REJECT;
    if (a->ret_cnt > 0 && a->frames_total > 16 && a->cur_ret != a->ret_val) flags |= 1u << ANOM_R_RETLEN;
    if (c.sof_cands > 1) flags |= 1u << ANOM_R_MULTI_SOF;
    if (!a->have_off_ref) { a->off_ref = frame_off; a->have_off_ref = true; }
    else if (frame_off != a->off_ref) flags |= 1u << ANOM_R_OFFSET;
    c.flags = flags;

    /* Majority-vote tracker for the usual read() length */
    if (a->ret_cnt == 0) { a->ret_val = a->cur_ret; a->ret_cnt = 1; }
    else if (a->cur_ret == a->ret_val) a->ret_cnt++;
    else a->ret_cnt--;

    handle_frame(a, &c);
}

void anomaly_on_duss_frame(anomaly_t *a, const uint8_t *buf, size_t len, uint64_t t_ns) {
    if (!a || !a->enabled || len < DUSS_UPLINK_LEN) return;
    frame_ctx_t c;
    memset(&c, 0, sizeof(c));
    c.is_nrf = false;
    c.v[0] = u11(buf, len, BIT_ROLL);
    c.v[1] = u11(buf, len, BIT_PITCH);
    c.v[2] = u11(buf, len, BIT_THROTTLE);
    c.v[3] = u11(buf, len, BIT_YAW);
    c.v[4] = u11(buf, len, BIT_WHEEL);
    c.raw = buf;
    c.raw_len = (uint32_t)len;
    c.frame = buf;
    c.frame_len = DUSS_UPLINK_LEN;
    c.t_ns = t_ns;
    handle_frame(a, &c);
}

void anomaly_flush(anomaly_t *a) {
    if (a && a->enabled && a->pending) resolve(a, ANOM_CLASS_UNRESOLVED);
}

void anomaly_print_summary(const anomaly_t *a) {
    if (!a || !a->enabled) return;
    FILE *o = a->out;
    fprintf(o, "[anomaly-summary] frames=%" PRIu64 " events=%" PRIu64 " transient=%" PRIu64
               " step=%" PRIu64 " other=%" PRIu64 " unresolved=%" PRIu64
               " | rejected reads: total=%" PRIu64 " bad-checksum=%" PRIu64 " no-SOF=%" PRIu64
               " | jump>=%u on >=%u of roll/pitch/wheel\n",
            a->frames_total, a->events, a->ev_transient, a->ev_step, a->ev_other,
            a->ev_unresolved, a->rej_total, a->rej_bad_chk, a->rej_no_sof,
            a->jump_thresh, a->min_axes);
    fprintf(o, "[anomaly-summary] rule                      flagged-anomalies  flagged-normal-frames (of %" PRIu64 ")\n",
            a->frames_normal);
    for (int r = 0; r < ANOM_R_COUNT; r++) {
        fprintf(o, "[anomaly-summary]   %-24s %10" PRIu64 " / %-6" PRIu64 " %12" PRIu64 "\n",
                RULE_NAME[r], a->ev_flag[r], a->events, a->normal_flag[r]);
    }
    fflush(o);
}
