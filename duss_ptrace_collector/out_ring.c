#include "duss_tap.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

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

        printf("{\"t_ns\":%" PRIu64 ",\"seq\":%u,\"roll\":%u,\"pitch\":%u,"
               "\"throttle\":%u,\"yaw\":%u,\"wheel\":%u,\"sw1\":%u,\"sw2\":%u,"
               "\"gap\":%u}\n",
               f.t_ns, f.seq, f.roll, f.pitch, f.throttle, f.yaw, f.wheel,
               f.sw1, f.sw2, f.seq_gap);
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

/* Never blocks the ptrace loop: drops newest frame if ring is full */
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
