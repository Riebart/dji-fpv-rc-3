#include "duss_tap.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void stats_init(stats_t *s) {
    memset(s, 0, sizeof(*s));
    s->min_dt_ns = UINT64_MAX;
    s->start_ns = now_ns();
    s->interval_start_ns = s->start_ns;
}

void stats_record_copy(stats_t *s, uint64_t dt_ns) {
    s->copy_samples++;
    s->sum_copy_ns += dt_ns;
    if (dt_ns > s->max_copy_ns) s->max_copy_ns = dt_ns;
}

void stats_record_stop(stats_t *s, uint64_t dt_ns) {
    s->stop_samples++;
    s->sum_stop_ns += dt_ns;
    if (dt_ns > s->max_stop_ns) s->max_stop_ns = dt_ns;
}

uint8_t stats_record_msg(stats_t *s, uint64_t t_ns, uint8_t seq, bool track_seq) {
    s->count++;
    s->interval_count++;

    uint8_t gap = 0;
    if (track_seq) {
        if (s->have_seq) {
            gap = (uint8_t)(seq - s->last_seq - 1);
            if (gap > 0) {
                s->seq_gaps++;
                s->missed_frames += gap;
            }
        }
        s->have_seq = true;
        s->last_seq = seq;
    }

    if (s->last_msg_ns != 0 && t_ns > s->last_msg_ns) {
        uint64_t dt = t_ns - s->last_msg_ns;
        s->dt_samples++;
        if (dt < s->min_dt_ns) s->min_dt_ns = dt;
        if (dt > s->max_dt_ns) s->max_dt_ns = dt;
        s->sum_dt_ns += dt;

        double delta = (double)dt - s->mean_dt_ns;
        s->mean_dt_ns += delta / (double)s->dt_samples;
        double delta2 = (double)dt - s->mean_dt_ns;
        s->m2_dt_ns += delta * delta2;

        s->dt_ring[s->dt_ring_idx] = dt;
        s->dt_ring_idx = (s->dt_ring_idx + 1) % RING_CAP;
        if (s->dt_ring_len < RING_CAP) s->dt_ring_len++;
    }
    if (t_ns > s->last_msg_ns) {
        s->last_msg_ns = t_ns;
    }
    return gap;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

void stats_print(stats_t *s, uint64_t dropped_out, double expected_hz, bool reset_interval) {
    static uint64_t sort_buf[RING_CAP];

    uint64_t now = now_ns();
    uint64_t elapsed_ns = now - s->start_ns;
    double elapsed_s = elapsed_ns > 0 ? (double)elapsed_ns / 1e9 : 1e-9;
    double total_hz = (double)s->count / elapsed_s;

    uint64_t iv_ns = now - s->interval_start_ns;
    double iv_s = iv_ns > 0 ? (double)iv_ns / 1e9 : 1e-9;
    double iv_hz = (double)s->interval_count / iv_s;

    double avg_dt_ms = 0.0, min_dt_ms = 0.0, max_dt_ms = 0.0, std_dt_ms = 0.0, p99_dt_ms = 0.0;
    if (s->dt_samples > 0 && s->min_dt_ns != UINT64_MAX) {
        avg_dt_ms = (double)s->sum_dt_ns / (double)s->dt_samples / 1e6;
        min_dt_ms = (double)s->min_dt_ns / 1e6;
        max_dt_ms = (double)s->max_dt_ns / 1e6;
        if (s->dt_samples > 1) {
            double var = s->m2_dt_ns / (double)(s->dt_samples - 1);
            std_dt_ms = sqrt(var > 0.0 ? var : 0.0) / 1e6;
        }
        if (s->dt_ring_len > 0) {
            memcpy(sort_buf, s->dt_ring, s->dt_ring_len * sizeof(uint64_t));
            qsort(sort_buf, s->dt_ring_len, sizeof(uint64_t), cmp_u64);
            size_t idx = (size_t)floor(0.99 * (double)(s->dt_ring_len - 1));
            p99_dt_ms = (double)sort_buf[idx] / 1e6;
        }
    }

    double avg_copy_us = s->copy_samples ? ((double)s->sum_copy_ns / (double)s->copy_samples) / 1e3 : 0.0;
    double max_copy_us = (double)s->max_copy_ns / 1e3;
    double avg_stop_us = s->stop_samples ? ((double)s->sum_stop_ns / (double)s->stop_samples) / 1e3 : 0.0;
    double max_stop_us = (double)s->max_stop_ns / 1e3;

    bool behind = (s->seq_gaps > 0) ||
                  (dropped_out > 0) ||
                  (max_stop_us > 1000.0) ||
                  (expected_hz > 0.0 && s->interval_count > 0 && iv_hz < expected_hz * 0.90);

    fprintf(stderr,
            "[bench] status=%s msgs=%" PRIu64 " iv_rate=%.2fHz avg_rate=%.2fHz elapsed=%.2fs | "
            "gaps=%" PRIu64 " missed=%" PRIu64 " drop_out=%" PRIu64 " other=%" PRIu64 " | "
            "dt(ms) min=%.3f avg=%.3f p99=%.3f max=%.3f sd=%.3f | "
            "stop(us) avg=%.1f max=%.1f copy(us) avg=%.1f max=%.1f | "
            "rec other0=%" PRIu64 " unknown=%" PRIu64 " stick_variant=%" PRIu64 "\n",
            behind ? "BEHIND" : "OK",
            s->count, iv_hz, total_hz, elapsed_s,
            s->seq_gaps, s->missed_frames, dropped_out, s->non_rc_datagrams,
            min_dt_ms, avg_dt_ms, p99_dt_ms, max_dt_ms, std_dt_ms,
            avg_stop_us, max_stop_us, avg_copy_us, max_copy_us,
            s->other_records, s->unknown_records, s->stick_variants);

    if (reset_interval) {
        s->interval_count = 0;
        s->interval_start_ns = now;
    }
}
