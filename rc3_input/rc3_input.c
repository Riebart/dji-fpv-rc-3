#define _GNU_SOURCE
#include "rc3_input.h"

#include <ctype.h>
#include <dirent.h>
#include <elf.h>
#ifndef NT_PRSTATUS
#define NT_PRSTATUS 1
#endif
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(__aarch64__)
#include <sys/ptrace.h>
#include <linux/ptrace.h>
#endif
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define NRF_SOF         0x96
#define NRF_LEN         0x14
#define NRF_SLOT_OFFSET 0x20
#define NRF_COPY_LEN    64
#define MAX_TIDS        512

#ifndef PTRACE_O_TRACESYSGOOD
#define PTRACE_O_TRACESYSGOOD 0x00000001
#endif
#ifndef PTRACE_EVENT_STOP
#define PTRACE_EVENT_STOP 128
#endif

#if defined(__aarch64__)
static uint64_t mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
#endif

static uint16_t extract_u11_lsb(const uint8_t *p, size_t len, int bitstart) {
    uint16_t v = 0;
    for (int i = 0; i < 11; i++) {
        int bp = bitstart + i;
        size_t b = (size_t)(bp / 8);
        int bit = bp % 8;
        if (b < len) v |= (uint16_t)(((p[b] >> bit) & 1u) << i);
    }
    return v;
}

bool rc3_decode_nrf_frame(const uint8_t *buf, size_t len, uint64_t t_ns, rc3_state_t *out) {
    if (!buf || !out || len < NRF_LEN) return false;

    const uint8_t *frame = NULL;
    if (buf[0] == NRF_SOF && buf[1] == NRF_LEN) {
        frame = buf;
    } else if (len >= NRF_SLOT_OFFSET + NRF_LEN &&
               buf[NRF_SLOT_OFFSET] == NRF_SOF && buf[NRF_SLOT_OFFSET + 1] == NRF_LEN) {
        frame = buf + NRF_SLOT_OFFSET;
    } else {
        for (size_t i = 0; i + NRF_LEN <= len; i++) {
            if (buf[i] == NRF_SOF && buf[i + 1] == NRF_LEN) {
                frame = buf + i;
                break;
            }
        }
    }
    if (!frame) return false;

    /* Additive checksum: sum(frame[5..19]) & 0xFF == frame[3] */
    uint8_t sum = 0;
    for (int i = 5; i < NRF_LEN; i++) sum = (uint8_t)(sum + frame[i]);
    if (sum != frame[3]) return false;

    const uint8_t *payload = frame + 4;
    out->t_ns      = t_ns;
    out->roll      = extract_u11_lsb(payload, 16, 32);
    out->pitch     = extract_u11_lsb(payload, 16, 43);
    out->throttle  = extract_u11_lsb(payload, 16, 54);
    out->yaw       = extract_u11_lsb(payload, 16, 65);
    out->wheel     = extract_u11_lsb(payload, 16, 76);
    out->sw2       = frame[18];
    out->sw1       = frame[19];
    out->connected = true;
    return true;
}

typedef struct {
    pid_t     tid;
    bool      attached;
    bool      in_syscall;
    bool      saw_fd;
    uintptr_t buf_ptr;
    size_t    len;
    bool      capturing;
} rc3_tid_t;

struct rc3_handle {
    char             proc_name[128];
    char             nrf_dev[256];
    double           prune_after_s;
    atomic_bool      stop_req;
    pthread_t        thread;
    bool             started;

    pthread_mutex_t  state_mtx;
    rc3_state_t      latest;
    uint64_t         last_polled_frame;
};

#if defined(__aarch64__)

static pid_t find_pid(const char *name) {
    DIR *d = opendir("/proc");
    if (!d) return -1;
    struct dirent *ent;
    pid_t found = -1;
    while ((ent = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)ent->d_name[0])) continue;
        pid_t pid = (pid_t)strtol(ent->d_name, NULL, 10);
        if (pid <= 0) continue;
        char path[256], comm[128] = {0};
        snprintf(path, sizeof(path), "/proc/%d/comm", pid);
        FILE *f = fopen(path, "r");
        if (f) {
            if (fgets(comm, sizeof(comm), f)) {
                size_t l = strlen(comm);
                while (l > 0 && (comm[l - 1] == '\n' || comm[l - 1] == '\r')) comm[--l] = '\0';
            }
            fclose(f);
        }
        if (strcmp(comm, name) == 0) { found = pid; break; }
    }
    closedir(d);
    return found;
}

static int find_fd(pid_t pid, const char *dev_path) {
    char dirp[128];
    snprintf(dirp, sizeof(dirp), "/proc/%d/fd", pid);
    DIR *d = opendir(dirp);
    if (!d) return -1;
    struct dirent *ent;
    int res = -1;
    while ((ent = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)ent->d_name[0])) continue;
        char lp[512], tgt[256];
        snprintf(lp, sizeof(lp), "%s/%s", dirp, ent->d_name);
        ssize_t n = readlink(lp, tgt, sizeof(tgt) - 1);
        if (n > 0) {
            tgt[n] = '\0';
            if (strcmp(tgt, dev_path) == 0) { res = atoi(ent->d_name); break; }
        }
    }
    closedir(d);
    return res;
}

static void detach_tid(rc3_tid_t *t) {
    if (!t->attached) return;
    for (int r = 0; r < 3; r++) {
        if (ptrace(PTRACE_INTERRUPT, t->tid, 0, 0) < 0 && errno == ESRCH) { t->attached = false; return; }
        int st = 0;
        pid_t w = 0;
        struct timespec req = { .tv_sec = 0, .tv_nsec = 2 * 1000 * 1000 };
        for (int a = 0; a < 50; a++) {
            w = waitpid(t->tid, &st, __WALL | WNOHANG);
            if (w != 0) break;
            nanosleep(&req, NULL);
        }
        if (w < 0 && errno == ECHILD) { t->attached = false; return; }
        if (w == t->tid) {
            if (WIFEXITED(st) || WIFSIGNALED(st)) { t->attached = false; return; }
            int sig = 0;
            if (WIFSTOPPED(st)) {
                int s = WSTOPSIG(st), ev = (st >> 16) & 0xffff;
                if (ev == 0 && !(s & 0x80) && s != SIGTRAP) sig = s;
            }
            if (ptrace(PTRACE_DETACH, t->tid, 0, sig) == 0 || errno == ESRCH) { t->attached = false; return; }
        }
    }
    ptrace(PTRACE_DETACH, t->tid, 0, 0);
    t->attached = false;
}

static void *rc3_worker(void *arg) {
    rc3_handle_t *h = (rc3_handle_t *)arg;
    pid_t pid = find_pid(h->proc_name);
    if (pid <= 0) return NULL;
    int target_fd = find_fd(pid, h->nrf_dev);
    if (target_fd < 0) return NULL;

    rc3_tid_t tids[MAX_TIDS];
    size_t n_tids = 0;
    memset(tids, 0, sizeof(tids));

    char tdir[128];
    snprintf(tdir, sizeof(tdir), "/proc/%d/task", pid);
    DIR *d = opendir(tdir);
    if (d) {
        struct dirent *ent;
        while ((ent = readdir(d)) != NULL && n_tids < MAX_TIDS) {
            if (!isdigit((unsigned char)ent->d_name[0])) continue;
            pid_t tid = (pid_t)strtol(ent->d_name, NULL, 10);
            if (tid > 0 && ptrace(PTRACE_SEIZE, tid, 0, PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACECLONE) == 0) {
                tids[n_tids].tid = tid;
                tids[n_tids].attached = true;
                n_tids++;
                ptrace(PTRACE_INTERRUPT, tid, 0, 0);
            }
        }
        closedir(d);
    }
    if (n_tids == 0) return NULL;

    uint64_t start_ns = mono_ns();
    bool pruned = (h->prune_after_s <= 0.0);
    uint8_t buf[NRF_COPY_LEN];

    while (!atomic_load(&h->stop_req)) {
        int status = 0;
        pid_t w = waitpid(-1, &status, __WALL | WNOHANG);
        if (w == 0) {
            struct timespec slp = { .tv_sec = 0, .tv_nsec = 500 * 1000 }; /* 0.5ms */
            nanosleep(&slp, NULL);
            continue;
        }
        if (w < 0) {
            if (errno == EINTR) continue;
            break;
        }

        rc3_tid_t *st = NULL;
        for (size_t i = 0; i < n_tids; i++) {
            if (tids[i].tid == w && tids[i].attached) { st = &tids[i]; break; }
        }
        if (!st && n_tids < MAX_TIDS) {
            st = &tids[n_tids++];
            memset(st, 0, sizeof(*st));
            st->tid = w;
            st->attached = true;
        }

        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            if (st) st->attached = false;
            if (w == pid) break;
            continue;
        }

        if (WIFSTOPPED(status)) {
            int sig = WSTOPSIG(status);
            int ev = (status >> 16) & 0xffff;
            size_t got = 0;
            uint64_t t_now = mono_ns();

            if ((sig & 0x80) && st) {
                struct user_regs_struct regs;
                struct iovec io = { .iov_base = &regs, .iov_len = sizeof(regs) };
                if (ptrace(PTRACE_GETREGSET, w, (void *)NT_PRSTATUS, &io) == 0) {
                    if (!st->in_syscall) {
                        st->capturing = false;
                        if ((uint64_t)regs.regs[8] == __NR_read && (int)regs.regs[0] == target_fd) {
                            st->saw_fd = true;
                            st->capturing = true;
                            st->buf_ptr = (uintptr_t)regs.regs[1];
                            st->len = (size_t)regs.regs[2];
                        }
                        st->in_syscall = true;
                    } else {
                        int64_t ret = (int64_t)regs.regs[0];
                        if (st->capturing && ret > 0) {
                            size_t want = (size_t)ret;
                            if (want > NRF_COPY_LEN) want = NRF_COPY_LEN;
                            if (want > st->len) want = st->len;
                            struct iovec loc = { buf, want }, rem = { (void *)st->buf_ptr, want };
                            ssize_t n = process_vm_readv(w, &loc, 1, &rem, 1, 0);
                            if (n > 0) got = (size_t)n;
                        }
                        st->capturing = false;
                        st->in_syscall = false;
                    }
                } else {
                    st->in_syscall = !st->in_syscall;
                    st->capturing = false;
                }
                ptrace(PTRACE_SYSCALL, w, 0, 0);

                if (got > 0) {
                    rc3_state_t dec;
                    memset(&dec, 0, sizeof(dec));
                    if (rc3_decode_nrf_frame(buf, got, t_now, &dec)) {
                        pthread_mutex_lock(&h->state_mtx);
                        dec.frame_count = h->latest.frame_count + 1;
                        h->latest = dec;
                        pthread_mutex_unlock(&h->state_mtx);
                    }
                }
            } else if (ev == PTRACE_EVENT_CLONE || ev == PTRACE_EVENT_STOP) {
                ptrace(PTRACE_SYSCALL, w, 0, 0);
            } else {
                ptrace(PTRACE_SYSCALL, w, 0, (sig == SIGTRAP) ? 0 : sig);
            }
        }

        if (!pruned && (double)(mono_ns() - start_ns) / 1e9 >= h->prune_after_s) {
            bool any_sender = false;
            for (size_t i = 0; i < n_tids; i++) if (tids[i].attached && tids[i].saw_fd) any_sender = true;
            if (any_sender) {
                for (size_t i = 0; i < n_tids; i++) {
                    if (tids[i].attached && !tids[i].saw_fd) detach_tid(&tids[i]);
                }
                pruned = true;
            }
        }
    }

    for (size_t i = 0; i < n_tids; i++) detach_tid(&tids[i]);
    return NULL;
}

#else
static void *rc3_worker(void *arg) { (void)arg; return NULL; }
#endif

rc3_handle_t *rc3_start(const rc3_config_t *cfg) {
    rc3_handle_t *h = (rc3_handle_t *)calloc(1, sizeof(*h));
    if (!h) return NULL;
    snprintf(h->proc_name, sizeof(h->proc_name), "%s",
             (cfg && cfg->proc_name) ? cfg->proc_name : "dji_gfsk_agent");
    snprintf(h->nrf_dev, sizeof(h->nrf_dev), "%s",
             (cfg && cfg->nrf_dev_path) ? cfg->nrf_dev_path : "/dev/slave_nrf52810_rx");
    h->prune_after_s = (cfg && cfg->prune_after_s >= 0.0) ? cfg->prune_after_s : 1.0;
    atomic_init(&h->stop_req, false);
    pthread_mutex_init(&h->state_mtx, NULL);

    if (pthread_create(&h->thread, NULL, rc3_worker, h) != 0) {
        pthread_mutex_destroy(&h->state_mtx);
        free(h);
        return NULL;
    }
    h->started = true;
    return h;
}

bool rc3_poll(rc3_handle_t *h, rc3_state_t *out) {
    if (!h || !out) return false;
    pthread_mutex_lock(&h->state_mtx);
    *out = h->latest;
    bool fresh = (h->latest.frame_count != h->last_polled_frame);
    h->last_polled_frame = h->latest.frame_count;
    pthread_mutex_unlock(&h->state_mtx);
    return fresh;
}

void rc3_stop(rc3_handle_t *h) {
    if (!h) return;
    if (h->started) {
        atomic_store(&h->stop_req, true);
        pthread_join(h->thread, NULL);
        h->started = false;
    }
    pthread_mutex_destroy(&h->state_mtx);
    free(h);
}
