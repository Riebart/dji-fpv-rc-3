#include "duss_tap.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

size_t format_frame_json(const decoded_frame_t *f, char *out, size_t cap) {
    if (!out || cap == 0) return 0;
    int n;
    if (f->rec == REC_STICK) {
        n = snprintf(out, cap,
                     "{\"t_ns\":%" PRIu64 ",\"seq\":%u,\"roll\":%u,\"pitch\":%u,"
                     "\"throttle\":%u,\"yaw\":%u,\"wheel\":%u,\"sw1\":%u,\"sw2\":%u,"
                     "\"gap\":%u}",
                     f->t_ns, f->seq, f->roll, f->pitch, f->throttle, f->yaw, f->wheel,
                     f->sw1, f->sw2, f->seq_gap);
    } else {
        static const char hexd[] = "0123456789abcdef";
        char hex[2 * NRF_FRAME_LEN + 1];
        for (int i = 0; i < NRF_FRAME_LEN; i++) {
            hex[2 * i]     = hexd[f->raw[i] >> 4];
            hex[2 * i + 1] = hexd[f->raw[i] & 0x0f];
        }
        hex[2 * NRF_FRAME_LEN] = '\0';
        if (f->rec == REC_OTHER) {
            n = snprintf(out, cap,
                         "{\"type\":\"other\",\"kind\":%u,\"t_ns\":%" PRIu64 ",\"b10\":%u,\"raw\":\"%s\"}",
                         f->other_kind, f->t_ns, f->raw[10], hex);
        } else {
            n = snprintf(out, cap,
                         "{\"type\":\"unknown\",\"t_ns\":%" PRIu64 ",\"raw\":\"%s\"}",
                         f->t_ns, hex);
        }
    }
    if (n < 0) {
        out[0] = '\0';
        return 0;
    }
    return (size_t)n;
}

static void *out_writer_main(void *arg) {
    out_ring_t *r = (out_ring_t *)arg;
    for (;;) {
        decoded_frame_t f;
        pthread_mutex_lock(&r->mtx);
        while (r->head == r->tail && !r->done) {
            pthread_cond_wait(&r->cv, &r->mtx);
        }
        if (r->head == r->tail && r->done) {
            pthread_mutex_unlock(&r->mtx);
            break;
        }
        f = r->buf[r->tail];
        r->tail = (r->tail + 1) % OUT_RING_CAP;
        pthread_mutex_unlock(&r->mtx);

        char line[512];
        format_frame_json(&f, line, sizeof(line));
        fputs(line, stdout);
        fputc('\n', stdout);
        fflush(stdout);
    }
    return NULL;
}

bool out_ring_init(out_ring_t *r) {
    memset(r, 0, sizeof(*r));
    pthread_mutex_init(&r->mtx, NULL);
    pthread_cond_init(&r->cv, NULL);
    if (pthread_create(&r->thread, NULL, out_writer_main, r) != 0) {
        return false;
    }
    r->started = true;
    return true;
}

bool out_ring_try_push(out_ring_t *r, const decoded_frame_t *f) {
    if (!r->started) return true;
    if (pthread_mutex_trylock(&r->mtx) != 0) {
        r->dropped++;
        return false;
    }
    size_t next = (r->head + 1) % OUT_RING_CAP;
    bool ok = false;
    if (next == r->tail) {
        r->dropped++;
    } else {
        r->buf[r->head] = *f;
        r->head = next;
        ok = true;
        pthread_cond_signal(&r->cv);
    }
    pthread_mutex_unlock(&r->mtx);
    return ok;
}

uint64_t out_ring_dropped(out_ring_t *r) {
    if (!r->started) return 0;
    pthread_mutex_lock(&r->mtx);
    uint64_t d = r->dropped;
    pthread_mutex_unlock(&r->mtx);
    return d;
}

void out_ring_shutdown(out_ring_t *r) {
    if (!r->started) return;
    pthread_mutex_lock(&r->mtx);
    r->done = true;
    pthread_cond_signal(&r->cv);
    pthread_mutex_unlock(&r->mtx);
    pthread_join(r->thread, NULL);
    pthread_cond_destroy(&r->cv);
    pthread_mutex_destroy(&r->mtx);
    r->started = false;
}

/* ---- Non-blocking binary raw-dump ring buffer ---- */
/* Record wire format (little-endian): [uint64_t t_ns][uint32_t ret_len][uint32_t copy_len][data...] */
static void *raw_writer_main(void *arg) {
    raw_ring_t *r = (raw_ring_t *)arg;
    raw_record_t *tmp = (raw_record_t *)malloc(sizeof(*tmp));
    if (!tmp) return NULL;

    for (;;) {
        pthread_mutex_lock(&r->mtx);
        while (r->head == r->tail && !r->done) {
            pthread_cond_wait(&r->cv, &r->mtx);
        }
        if (r->head == r->tail && r->done) {
            pthread_mutex_unlock(&r->mtx);
            break;
        }
        *tmp = r->buf[r->tail];
        r->tail = (r->tail + 1) % r->cap;
        pthread_mutex_unlock(&r->mtx);

        uint8_t hdr[16];
        memcpy(hdr + 0, &tmp->t_ns, 8);
        memcpy(hdr + 8, &tmp->ret_len, 4);
        memcpy(hdr + 12, &tmp->copy_len, 4);
        fwrite(hdr, 1, sizeof(hdr), stdout);
        if (tmp->copy_len > 0) {
            fwrite(tmp->data, 1, tmp->copy_len, stdout);
        }
        fflush(stdout);
    }

    free(tmp);
    return NULL;
}

bool raw_ring_init(raw_ring_t *r, size_t cap) {
    memset(r, 0, sizeof(*r));
    if (cap < 2) cap = RAW_RING_CAP;
    r->buf = (raw_record_t *)calloc(cap, sizeof(raw_record_t));
    if (!r->buf) return false;
    r->cap = cap;
    pthread_mutex_init(&r->mtx, NULL);
    pthread_cond_init(&r->cv, NULL);
    if (pthread_create(&r->thread, NULL, raw_writer_main, r) != 0) {
        free(r->buf);
        r->buf = NULL;
        return false;
    }
    r->started = true;
    return true;
}

bool raw_ring_try_push(raw_ring_t *r, uint64_t t_ns, uint32_t ret_len,
                       const uint8_t *data, uint32_t copy_len) {
    if (!r->started || !r->buf) return true;
    if (copy_len > MAX_PAYLOAD_COPY) copy_len = MAX_PAYLOAD_COPY;
    if (pthread_mutex_trylock(&r->mtx) != 0) {
        r->dropped++;
        return false;
    }
    size_t next = (r->head + 1) % r->cap;
    bool ok = false;
    if (next == r->tail) {
        r->dropped++;
    } else {
        raw_record_t *slot = &r->buf[r->head];
        slot->t_ns = t_ns;
        slot->ret_len = ret_len;
        slot->copy_len = copy_len;
        if (copy_len > 0 && data) {
            memcpy(slot->data, data, copy_len);
        }
        r->head = next;
        ok = true;
        pthread_cond_signal(&r->cv);
    }
    pthread_mutex_unlock(&r->mtx);
    return ok;
}

uint64_t raw_ring_dropped(raw_ring_t *r) {
    if (!r->started) return 0;
    pthread_mutex_lock(&r->mtx);
    uint64_t d = r->dropped;
    pthread_mutex_unlock(&r->mtx);
    return d;
}

void raw_ring_shutdown(raw_ring_t *r) {
    if (!r->started) return;
    pthread_mutex_lock(&r->mtx);
    r->done = true;
    pthread_cond_signal(&r->cv);
    pthread_mutex_unlock(&r->mtx);
    pthread_join(r->thread, NULL);
    pthread_cond_destroy(&r->cv);
    pthread_mutex_destroy(&r->mtx);
    free(r->buf);
    r->buf = NULL;
    r->started = false;
}
