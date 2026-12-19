#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <elf.h>
#ifndef NT_PRSTATUS
#define NT_PRSTATUS 1
#endif
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/ptrace.h>
#include <math.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if !defined(__aarch64__)
#error "This register layout targets aarch64."
#endif

#ifndef PTRACE_O_TRACESYSGOOD
#define PTRACE_O_TRACESYSGOOD 0x00000001
#endif

#ifndef PTRACE_EVENT_STOP
#define PTRACE_EVENT_STOP 128
#endif

#define MAX_PAYLOAD_COPY 4096
#define MAX_IOV_COUNT    64
#define MAX_TIDS         512
#define RING_CAP         8192
#define OUT_RING_CAP     1024

/* 37-byte DUSS RC uplink datagram (dji_gfsk_agent -> dji_sys mailbox 0x1c01) */
#define DUSS_UPLINK_LEN  37
#define DUSS_MAGIC_0     0x21
#define DUSS_MAGIC_1     0x12
#define DUSS_MAGIC_2     0xad
#define DUSS_MAGIC_3     0xde
#define DUSS_CLASS_RC    0x1c
#define DUSS_SENDER_LO   0x03
#define DUSS_SENDER_HI   0x0e

/* 11-bit LSB-first stick & wheel bit offsets in the 37-byte DUSS packet */
#define BIT_ROLL         200
#define BIT_PITCH        211
#define BIT_THROTTLE     222
#define BIT_YAW          233
#define BIT_WHEEL        244

static volatile sig_atomic_t g_stop = 0;

static void handle_sig(int sig) {
    (void)sig;
    g_stop = 1;
}

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* ---- 1. Dynamic PID discovery ---- */
static pid_t find_pid_by_name(const char *target_name) {
    DIR *d = opendir("/proc");
    if (!d) return -1;

    struct dirent *ent;
    pid_t found = -1;
    int matches = 0;

    while ((ent = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)ent->d_name[0])) continue;
        pid_t pid = (pid_t)strtol(ent->d_name, NULL, 10);
        if (pid <= 0) continue;

        char path[256];
        snprintf(path, sizeof(path), "/proc/%d/comm", pid);
        FILE *f = fopen(path, "r");
        char comm[256] = {0};
        if (f) {
            if (fgets(comm, sizeof(comm), f)) {
                size_t len = strlen(comm);
                while (len > 0 && (comm[len - 1] == '\n' || comm[len - 1] == '\r')) {
                    comm[--len] = '\0';
                }
            }
            fclose(f);
        }

        bool match = (strcmp(comm, target_name) == 0);
        if (!match) {
            snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
            f = fopen(path, "rb");
            if (f) {
                char cmd[512] = {0};
                size_t n = fread(cmd, 1, sizeof(cmd) - 1, f);
                fclose(f);
                if (n > 0) {
                    const char *base = strrchr(cmd, '/');
                    base = base ? base + 1 : cmd;
                    if (strcmp(base, target_name) == 0 || strcmp(cmd, target_name) == 0) {
                        match = true;
                    }
                }
            }
        }

        if (match) {
            found = pid;
            matches++;
        }
    }
    closedir(d);

    if (matches == 0) return -1;
    if (matches > 1) {
        fprintf(stderr, "warn: %d processes matched '%s'; using PID %d\n",
                matches, target_name, found);
    }
    return found;
}

/* ---- 2. Exact /proc/net/unix abstract socket lookup ---- */
static bool find_unix_inode_for_name(const char *abstract_name, char *out_ino, size_t out_sz) {
    FILE *f = fopen("/proc/net/unix", "r");
    if (!f) return false;

    char line[1024];
    bool ok = false;

    while (fgets(line, sizeof(line), f)) {
        const char *p = line;
        const char *cols[8] = {0};
        size_t col_lens[8] = {0};
        int col = 0;

        while (*p && col < 7) {
            while (*p == ' ' || *p == '\t') p++;
            if (*p == '\0' || *p == '\n' || *p == '\r') break;
            const char *start = p;
            while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') p++;
            cols[col] = start;
            col_lens[col] = (size_t)(p - start);
            col++;
        }
        if (col < 7) continue;

        while (*p == ' ' || *p == '\t') p++;
        char path_buf[512] = {0};
        size_t plen = 0;
        while (*p && *p != '\n' && *p != '\r' && plen + 1 < sizeof(path_buf)) {
            path_buf[plen++] = *p++;
        }
        path_buf[plen] = '\0';

        const char *expected = abstract_name;
        char prefixed[512];
        if (abstract_name[0] != '@') {
            snprintf(prefixed, sizeof(prefixed), "@%s", abstract_name);
            expected = prefixed;
        }

        if (strcmp(path_buf, expected) == 0) {
            size_t copy_len = col_lens[6] < out_sz - 1 ? col_lens[6] : out_sz - 1;
            memcpy(out_ino, cols[6], copy_len);
            out_ino[copy_len] = '\0';
            ok = true;
            break;
        }
    }

    fclose(f);
    return ok;
}

/* ---- 3. Locate target fd in /proc/<pid>/fd ---- */
static int find_fd_for_inode(pid_t pid, const char *inode) {
    char dirpath[128];
    snprintf(dirpath, sizeof(dirpath), "/proc/%d/fd", pid);
    DIR *d = opendir(dirpath);
    if (!d) return -1;

    char needle[128];
    snprintf(needle, sizeof(needle), "socket:[%s]", inode);

    struct dirent *ent;
    int result = -1;
    while ((ent = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)ent->d_name[0])) continue;
        char linkpath[320], target[256];
        snprintf(linkpath, sizeof(linkpath), "%s/%s", dirpath, ent->d_name);
        ssize_t n = readlink(linkpath, target, sizeof(target) - 1);
        if (n <= 0) continue;
        target[n] = '\0';
        if (strcmp(target, needle) == 0) {
            result = atoi(ent->d_name);
            break;
        }
    }
    closedir(d);
    return result;
}

/* ---- 4. Non-blocking JSONL output ring buffer & writer thread ---- */
typedef struct {
    uint64_t t_ns;
    uint8_t  seq;
    uint16_t roll;
    uint16_t pitch;
    uint16_t throttle;
    uint16_t yaw;
    uint16_t wheel;
    uint8_t  sw1;
    uint8_t  sw2;
    uint8_t  seq_gap;
} decoded_frame_t;

typedef struct {
    decoded_frame_t buf[OUT_RING_CAP];
    size_t          head;
    size_t          tail;
    uint64_t        dropped;
    bool            done;
    pthread_mutex_t mtx;
    pthread_cond_t  cv;
    pthread_t       thread;
    bool            started;
} out_ring_t;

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

static bool out_ring_init(out_ring_t *r) {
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
static bool out_ring_try_push(out_ring_t *r, const decoded_frame_t *f) {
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

static uint64_t out_ring_dropped(out_ring_t *r) {
    if (!r->started) return 0;
    pthread_mutex_lock(&r->mtx);
    uint64_t d = r->dropped;
    pthread_mutex_unlock(&r->mtx);
    return d;
}

static void out_ring_shutdown(out_ring_t *r) {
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

/* ---- 5. Per-TID state & attach table ---- */
typedef enum {
    CAP_NONE = 0,
    CAP_CONTIG,
    CAP_IOV
} cap_kind_t;

typedef struct {
    pid_t      tid;
    bool       attached;
    bool       in_syscall;
    bool       saw_target_fd;
    uint64_t   nr;
    int        fd;
    cap_kind_t cap_kind;
    uintptr_t  buf_ptr;
    size_t     len;
    uintptr_t  iov_ptr;
    size_t     iov_cnt;
    uint64_t   t_entry_ns;
} tid_state_t;

typedef struct {
    tid_state_t entries[MAX_TIDS];
    size_t      count;
} tid_table_t;

static tid_state_t *tid_table_get_or_add(tid_table_t *tbl, pid_t tid, bool *created) {
    if (created) *created = false;
    tid_state_t *free_slot = NULL;
    for (size_t i = 0; i < tbl->count; i++) {
        if (tbl->entries[i].tid == tid && tbl->entries[i].attached) {
            return &tbl->entries[i];
        }
        if (!tbl->entries[i].attached && !free_slot) {
            free_slot = &tbl->entries[i];
        }
    }
    tid_state_t *s = free_slot;
    if (!s) {
        if (tbl->count >= MAX_TIDS) return NULL;
        s = &tbl->entries[tbl->count++];
    }
    memset(s, 0, sizeof(*s));
    s->tid = tid;
    if (created) *created = true;
    return s;
}

/* ---- 6. Jitter, lag, and overhead stats ---- */
typedef struct {
    uint64_t count;
    uint64_t interval_count;
    uint64_t interval_start_ns;
    uint64_t dt_samples;
    uint64_t syscall_events;
    uint64_t failed_syscalls;
    uint64_t non_rc_datagrams;
    uint64_t start_ns;
    uint64_t last_msg_ns;
    uint64_t sum_dt_ns;
    uint64_t min_dt_ns;
    uint64_t max_dt_ns;
    double   m2_dt_ns;
    double   mean_dt_ns;
    uint64_t dt_ring[RING_CAP];
    size_t   dt_ring_len;
    size_t   dt_ring_idx;

    bool     have_seq;
    uint8_t  last_seq;
    uint64_t seq_gaps;
    uint64_t missed_frames;

    uint64_t copy_samples;
    uint64_t sum_copy_ns;
    uint64_t max_copy_ns;

    uint64_t stop_samples;
    uint64_t sum_stop_ns;
    uint64_t max_stop_ns;
} stats_t;

static void stats_init(stats_t *s) {
    memset(s, 0, sizeof(*s));
    s->min_dt_ns = UINT64_MAX;
    s->start_ns = now_ns();
    s->interval_start_ns = s->start_ns;
}

static void stats_record_copy(stats_t *s, uint64_t dt_ns) {
    s->copy_samples++;
    s->sum_copy_ns += dt_ns;
    if (dt_ns > s->max_copy_ns) s->max_copy_ns = dt_ns;
}

static void stats_record_stop(stats_t *s, uint64_t dt_ns) {
    s->stop_samples++;
    s->sum_stop_ns += dt_ns;
    if (dt_ns > s->max_stop_ns) s->max_stop_ns = dt_ns;
}

static uint8_t stats_record_msg(stats_t *s, uint64_t t_ns, uint8_t seq) {
    s->count++;
    s->interval_count++;

    uint8_t gap = 0;
    if (s->have_seq) {
        gap = (uint8_t)(seq - s->last_seq - 1);
        if (gap > 0) {
            s->seq_gaps++;
            s->missed_frames += gap;
        }
    }
    s->have_seq = true;
    s->last_seq = seq;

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

static void stats_print(stats_t *s, uint64_t dropped_out, double expected_hz, bool reset_interval) {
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
            "stop(us) avg=%.1f max=%.1f copy(us) avg=%.1f max=%.1f\n",
            behind ? "BEHIND" : "OK",
            s->count, iv_hz, total_hz, elapsed_s,
            s->seq_gaps, s->missed_frames, dropped_out, s->non_rc_datagrams,
            min_dt_ms, avg_dt_ms, p99_dt_ms, max_dt_ms, std_dt_ms,
            avg_stop_us, max_stop_us, avg_copy_us, max_copy_us);

    if (reset_interval) {
        s->interval_count = 0;
        s->interval_start_ns = now;
    }
}

/* ---- 7. 37-byte DUSS RC uplink decoder ---- */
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

static void parse_duss_rc_datagram(const uint8_t *buf, size_t len,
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
    uint8_t gap = stats_record_msg(stats, t_ns, seq);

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

/* ---- 8. Process memory copy helpers ---- */
static ssize_t read_tracee_mem(pid_t tid, uintptr_t remote_addr, void *dst, size_t len) {
    if (len == 0 || remote_addr == 0) return 0;
    if (len > MAX_PAYLOAD_COPY) len = MAX_PAYLOAD_COPY;

    struct iovec local = { .iov_base = dst, .iov_len = len };
    struct iovec remote = { .iov_base = (void *)remote_addr, .iov_len = len };
    ssize_t n = process_vm_readv(tid, &local, 1, &remote, 1, 0);
    if (n >= 0) return n;

    uint8_t *out = (uint8_t *)dst;
    size_t copied = 0;
    while (copied < len) {
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, tid, (void *)(remote_addr + copied), NULL);
        if (word == -1 && errno != 0) break;
        size_t chunk = sizeof(word);
        if (copied + chunk > len) chunk = len - copied;
        memcpy(out + copied, &word, chunk);
        copied += chunk;
    }
    return (ssize_t)copied;
}

static size_t read_tracee_iov_payload(pid_t tid, uintptr_t iov_ptr, size_t iov_cnt,
                                      uint8_t *dst, size_t dst_cap) {
    if (iov_ptr == 0 || iov_cnt == 0 || dst_cap == 0) return 0;
    if (iov_cnt > MAX_IOV_COUNT) iov_cnt = MAX_IOV_COUNT;

    struct iovec remote_iovs[MAX_IOV_COUNT];
    size_t iov_bytes = iov_cnt * sizeof(struct iovec);
    ssize_t got = read_tracee_mem(tid, iov_ptr, remote_iovs, iov_bytes);
    if (got <= 0) return 0;
    size_t actual_cnt = (size_t)got / sizeof(struct iovec);

    size_t total = 0;
    for (size_t i = 0; i < actual_cnt && total < dst_cap; i++) {
        size_t chunk = remote_iovs[i].iov_len;
        if (chunk == 0) continue;
        if (total + chunk > dst_cap) chunk = dst_cap - total;
        ssize_t n = read_tracee_mem(tid, (uintptr_t)remote_iovs[i].iov_base, dst + total, chunk);
        if (n <= 0) break;
        total += (size_t)n;
    }
    return total;
}

/* ---- 9. Seize, prune non-sending threads, & guaranteed clean detach ---- */
static bool seize_tid(pid_t tid, tid_table_t *tbl) {
    bool created = false;
    tid_state_t *st = tid_table_get_or_add(tbl, tid, &created);
    if (!st) return false;
    if (st->attached) return true;

    unsigned long opts = PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACECLONE;
    if (ptrace(PTRACE_SEIZE, tid, 0, opts) < 0) {
        return false;
    }
    st->attached = true;
    ptrace(PTRACE_INTERRUPT, tid, 0, 0);
    return true;
}

static void seed_all_threads(pid_t pid, tid_table_t *tbl) {
    char path[128];
    snprintf(path, sizeof(path), "/proc/%d/task", pid);
    DIR *d = opendir(path);
    if (!d) {
        seize_tid(pid, tbl);
        return;
    }
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (!isdigit((unsigned char)ent->d_name[0])) continue;
        pid_t tid = (pid_t)strtol(ent->d_name, NULL, 10);
        if (tid > 0) seize_tid(tid, tbl);
    }
    closedir(d);
}

static bool detach_single_tid(tid_state_t *st) {
    if (!st->attached) return true;

    for (int round = 0; round < 3; round++) {
        if (ptrace(PTRACE_INTERRUPT, st->tid, 0, 0) < 0 && errno == ESRCH) {
            st->attached = false;
            return true;
        }

        int status = 0;
        pid_t w = 0;
        struct timespec req = { .tv_sec = 0, .tv_nsec = 2 * 1000 * 1000 }; /* 2ms */
        for (int attempt = 0; attempt < 50; attempt++) {
            w = waitpid(st->tid, &status, __WALL | WNOHANG);
            if (w != 0) break;
            nanosleep(&req, NULL);
        }

        if (w < 0) {
            if (errno == ECHILD) {
                st->attached = false;
                return true;
            }
            continue;
        }

        if (w == st->tid) {
            if (WIFEXITED(status) || WIFSIGNALED(status)) {
                st->attached = false;
                return true;
            }
            int fwd_sig = 0;
            if (WIFSTOPPED(status)) {
                int sig = WSTOPSIG(status);
                int event = (status >> 16) & 0xffff;
                if (event == 0 && !(sig & 0x80) && sig != SIGTRAP) {
                    fwd_sig = sig;
                }
            }
            if (ptrace(PTRACE_DETACH, st->tid, 0, fwd_sig) == 0 || errno == ESRCH) {
                st->attached = false;
                return true;
            }
        }
    }

    /* Final best-effort detach if thread was already stopped before our loop */
    if (ptrace(PTRACE_DETACH, st->tid, 0, 0) == 0 || errno == ESRCH) {
        st->attached = false;
        return true;
    }
    fprintf(stderr, "warn: failed to cleanly detach tid %d (errno=%d)\n", st->tid, errno);
    return false;
}

static void prune_idle_threads(tid_table_t *tbl) {
    size_t senders = 0;
    for (size_t i = 0; i < tbl->count; i++) {
        if (tbl->entries[i].attached && tbl->entries[i].saw_target_fd) {
            senders++;
        }
    }
    if (senders == 0) return;

    size_t detached = 0;
    for (size_t i = 0; i < tbl->count; i++) {
        tid_state_t *st = &tbl->entries[i];
        if (st->attached && !st->saw_target_fd) {
            if (detach_single_tid(st)) detached++;
        }
    }
    if (detached > 0) {
        fprintf(stderr, "info: pruned %zu non-sending thread(s); tracing %zu sender thread(s)\n",
                detached, senders);
    }
}

static void detach_all_threads(tid_table_t *tbl) {
    for (size_t i = 0; i < tbl->count; i++) {
        detach_single_tid(&tbl->entries[i]);
    }
}

/* Returns: 1 = ENTRY, 0 = EXIT, -1 = unsupported */
static int query_syscall_direction(pid_t tid) {
#ifdef PTRACE_GET_SYSCALL_INFO
    struct ptrace_syscall_info info;
    memset(&info, 0, sizeof(info));
    if (ptrace(PTRACE_GET_SYSCALL_INFO, tid, sizeof(info), &info) >= 0) {
        if (info.op == PTRACE_SYSCALL_INFO_ENTRY) return 1;
        if (info.op == PTRACE_SYSCALL_INFO_EXIT) return 0;
    }
#else
    (void)tid;
#endif
    return -1;
}

int main(int argc, char **argv) {
    const char *proc_name = "dji_gfsk_agent";
    const char *mailbox = "@/duss/mb/0xe03";
    int explicit_fd = -1;
    bool quiet = false;
    double report_interval_s = 2.0;
    double expected_hz = 199.0;
    double prune_after_s = 1.0;
    unsigned int duration_s = 10; /* Dead-man's timer (0 = run until signal) */

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) proc_name = argv[++i];
        else if (strcmp(argv[i], "--mailbox") == 0 && i + 1 < argc) mailbox = argv[++i];
        else if (strcmp(argv[i], "--fd") == 0 && i + 1 < argc) explicit_fd = atoi(argv[++i]);
        else if (strcmp(argv[i], "--quiet") == 0) quiet = true;
        else if (strcmp(argv[i], "--report") == 0 && i + 1 < argc) report_interval_s = atof(argv[++i]);
        else if (strcmp(argv[i], "--expected-hz") == 0 && i + 1 < argc) expected_hz = atof(argv[++i]);
        else if (strcmp(argv[i], "--prune-after") == 0 && i + 1 < argc) prune_after_s = atof(argv[++i]);
        else if (strcmp(argv[i], "--duration") == 0 && i + 1 < argc) {
            duration_s = (unsigned int)strtoul(argv[++i], NULL, 10);
        } else {
            fprintf(stderr,
                    "Usage: %s [--name <comm>] [--mailbox <@/duss/mb/...>] [--fd <n>] "
                    "[--report <sec>] [--expected-hz <hz>] [--prune-after <sec>] "
                    "[--duration <sec>] [--quiet]\n",
                    argv[0]);
            return 2;
        }
    }

    pid_t pid = find_pid_by_name(proc_name);
    if (pid <= 0) {
        fprintf(stderr, "error: could not find process '%s' in /proc\n", proc_name);
        return 1;
    }

    int target_fd = explicit_fd;
    char inode[64] = {0};
    if (target_fd < 0) {
        if (!find_unix_inode_for_name(mailbox, inode, sizeof(inode))) {
            fprintf(stderr, "error: mailbox '%s' not found in /proc/net/unix\n", mailbox);
            return 1;
        }
        target_fd = find_fd_for_inode(pid, inode);
        if (target_fd < 0) {
            fprintf(stderr, "error: inode %s not found in /proc/%d/fd\n", inode, pid);
            return 1;
        }
    }

    fprintf(stderr, "target: pid=%d (%s) mailbox=%s inode=%s fd=%d\n",
            pid, proc_name, mailbox, inode[0] ? inode : "manual", target_fd);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_sig;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    sigaction(SIGALRM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    out_ring_t out_ring;
    memset(&out_ring, 0, sizeof(out_ring));
    if (!quiet && !out_ring_init(&out_ring)) {
        fprintf(stderr, "error: failed to start output writer thread\n");
        return 1;
    }

    tid_table_t tids;
    memset(&tids, 0, sizeof(tids));
    seed_all_threads(pid, &tids);
    if (tids.count == 0) {
        fprintf(stderr, "error: failed to PTRACE_SEIZE any thread of PID %d\n", pid);
        out_ring_shutdown(&out_ring);
        return 1;
    }

    if (duration_s > 0) alarm(duration_s);

    static uint8_t payload_buf[MAX_PAYLOAD_COPY];
    stats_t stats;
    stats_init(&stats);
    uint64_t last_report_ns = stats.start_ns;
    bool pruned = (prune_after_s <= 0.0);
    int syscall_info_supported = -1;

    while (!g_stop) {
        int status = 0;
        pid_t w = waitpid(-1, &status, __WALL);
        if (w < 0) {
            if (errno == EINTR) continue;
            break;
        }

        uint64_t t_stop = now_ns();

        bool created = false;
        tid_state_t *st = tid_table_get_or_add(&tids, w, &created);
        if (st && created) {
            st->attached = true;
            st->in_syscall = false;
        }

        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            if (st) st->attached = false;
            if (w == pid) break;
            continue;
        }

        if (WIFSTOPPED(status)) {
            int sig = WSTOPSIG(status);
            int event = (status >> 16) & 0xffff;

            if (sig & 0x80) {
                size_t captured_len = 0;
                uint64_t captured_ts = 0;

                struct user_regs_struct regs;
                struct iovec io = { .iov_base = &regs, .iov_len = sizeof(regs) };
                if (ptrace(PTRACE_GETREGSET, w, (void *)NT_PRSTATUS, &io) == 0 && st) {
                    bool is_entry;
                    if (syscall_info_supported != 0) {
                        int dir = query_syscall_direction(w);
                        if (dir >= 0) {
                            syscall_info_supported = 1;
                            is_entry = (dir == 1);
                        } else {
                            syscall_info_supported = 0;
                            is_entry = !st->in_syscall;
                        }
                    } else {
                        is_entry = !st->in_syscall;
                    }

                    if (is_entry) {
                        uint64_t nr = regs.regs[8];
                        int fd = (int)regs.regs[0];
                        st->nr = nr;
                        st->fd = fd;
                        st->cap_kind = CAP_NONE;
                        st->t_entry_ns = t_stop;

                        if (fd == target_fd) {
                            if (nr == __NR_sendto || nr == __NR_write) {
                                st->saw_target_fd = true;
                                st->cap_kind = CAP_CONTIG;
                                st->buf_ptr = (uintptr_t)regs.regs[1];
                                st->len = (size_t)regs.regs[2];
                            } else if (nr == __NR_writev) {
                                st->saw_target_fd = true;
                                st->cap_kind = CAP_IOV;
                                st->iov_ptr = (uintptr_t)regs.regs[1];
                                st->iov_cnt = (size_t)regs.regs[2];
                            } else if (nr == __NR_sendmsg) {
                                struct msghdr msg;
                                ssize_t mg = read_tracee_mem(w, (uintptr_t)regs.regs[1], &msg, sizeof(msg));
                                if (mg == (ssize_t)sizeof(msg)) {
                                    st->saw_target_fd = true;
                                    st->cap_kind = CAP_IOV;
                                    st->iov_ptr = (uintptr_t)msg.msg_iov;
                                    st->iov_cnt = msg.msg_iovlen;
                                }
                            }
                        }
                        st->in_syscall = true;
                    } else {
                        int64_t ret = (int64_t)regs.regs[0];
                        if (st->cap_kind != CAP_NONE) {
                            if (ret < 0) {
                                stats.failed_syscalls++;
                            } else {
                                stats.syscall_events++;
                                size_t limit = (size_t)ret;
                                if (limit > sizeof(payload_buf)) limit = sizeof(payload_buf);

                                uint64_t t0 = now_ns();
                                if (st->cap_kind == CAP_CONTIG) {
                                    size_t want = st->len < limit ? st->len : limit;
                                    ssize_t r = read_tracee_mem(w, st->buf_ptr, payload_buf, want);
                                    if (r > 0) captured_len = (size_t)r;
                                } else if (st->cap_kind == CAP_IOV) {
                                    captured_len = read_tracee_iov_payload(w, st->iov_ptr, st->iov_cnt,
                                                                           payload_buf, limit);
                                }
                                uint64_t t1 = now_ns();
                                if (captured_len > 0) {
                                    stats_record_copy(&stats, t1 - t0);
                                    captured_ts = st->t_entry_ns;
                                }
                            }
                        }
                        st->cap_kind = CAP_NONE;
                        st->in_syscall = false;
                    }
                } else if (st && syscall_info_supported == 0) {
                    /* Keep fallback toggle synchronized if GETREGSET transiently fails */
                    st->in_syscall = !st->in_syscall;
                    st->cap_kind = CAP_NONE;
                }

                /* Resume tracee BEFORE decoding/enqueuing to minimize stop latency */
                ptrace(PTRACE_SYSCALL, w, 0, 0);
                stats_record_stop(&stats, now_ns() - t_stop);

                if (captured_len > 0) {
                    parse_duss_rc_datagram(payload_buf, captured_len, quiet, &stats,
                                           &out_ring, captured_ts);
                }
            } else if (event == PTRACE_EVENT_CLONE) {
                ptrace(PTRACE_SYSCALL, w, 0, 0);
            } else if (event == PTRACE_EVENT_STOP) {
                ptrace(PTRACE_SYSCALL, w, 0, 0);
            } else {
                int fwd_sig = (sig == SIGTRAP) ? 0 : sig;
                ptrace(PTRACE_SYSCALL, w, 0, fwd_sig);
            }
        }

        uint64_t now = now_ns();
        if (!pruned && (double)(now - stats.start_ns) / 1e9 >= prune_after_s) {
            prune_idle_threads(&tids);
            pruned = true;
        }
        if (report_interval_s > 0.0 && (double)(now - last_report_ns) / 1e9 >= report_interval_s) {
            stats_print(&stats, out_ring_dropped(&out_ring), expected_hz, true);
            last_report_ns = now;
        }
    }

    detach_all_threads(&tids);
    stats_print(&stats, out_ring_dropped(&out_ring), expected_hz, false);
    out_ring_shutdown(&out_ring);
    return 0;
}
