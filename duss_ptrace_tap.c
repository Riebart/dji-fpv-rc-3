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
#define DUSS_SOF         0x55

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

/* ---- 1. Dynamic PID discovery (no guessing/defaults) ---- */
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

/* ---- 4. Per-TID state & attach table ---- */
typedef enum {
    CAP_NONE = 0,
    CAP_CONTIG,
    CAP_IOV
} cap_kind_t;

typedef struct {
    pid_t      tid;
    bool       attached;
    bool       in_syscall;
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

/* ---- 5. Jitter & benchmark stats ---- */
typedef struct {
    uint64_t count;
    uint64_t dt_samples;
    uint64_t syscall_events;
    uint64_t failed_syscalls;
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

    uint64_t copy_samples;
    uint64_t sum_copy_ns;
    uint64_t max_copy_ns;
} stats_t;

static void stats_init(stats_t *s) {
    memset(s, 0, sizeof(*s));
    s->min_dt_ns = UINT64_MAX;
    s->start_ns = now_ns();
}

static void stats_record_copy(stats_t *s, uint64_t dt_ns) {
    s->copy_samples++;
    s->sum_copy_ns += dt_ns;
    if (dt_ns > s->max_copy_ns) s->max_copy_ns = dt_ns;
}

static void stats_record_msg(stats_t *s, uint64_t t_ns) {
    s->count++;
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
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

static void stats_print(const stats_t *s) {
    static uint64_t sort_buf[RING_CAP];

    uint64_t elapsed_ns = now_ns() - s->start_ns;
    double elapsed_s = elapsed_ns > 0 ? (double)elapsed_ns / 1e9 : 1e-9;
    double hz = (double)s->count / elapsed_s;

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

    fprintf(stderr,
            "\n[bench] msgs=%" PRIu64 " ok_calls=%" PRIu64 " err_calls=%" PRIu64
            " rate=%.2fHz elapsed=%.2fs | "
            "dt(ms) min=%.3f avg=%.3f p99=%.3f max=%.3f jitter_sd=%.3f | "
            "vm_readv avg=%.2fus max=%.2fus\n",
            s->count, s->syscall_events, s->failed_syscalls, hz, elapsed_s,
            min_dt_ms, avg_dt_ms, p99_dt_ms, max_dt_ms, std_dt_ms,
            avg_copy_us, max_copy_us);
}

/* ---- 6. DUSS frame parser ---- */
static void parse_duss_buffer(const uint8_t *buf, size_t len,
                              uint8_t filter_set, uint8_t filter_id,
                              bool use_filter, bool quiet,
                              stats_t *stats, uint64_t t_ns) {
    for (size_t i = 0; i + 5 < len; i++) {
        if (buf[i] != DUSS_SOF) continue;

        uint16_t frame_len = (uint16_t)(buf[i + 1] & 0x3f);
        if (frame_len < 6 || i + frame_len > len) {
            frame_len = buf[i + 2];
            if (frame_len < 6 || i + frame_len > len) continue;
        }

        uint8_t cmd_set = buf[i + 3];
        uint8_t cmd_id  = buf[i + 4];
        if (!use_filter || (cmd_set == filter_set && cmd_id == filter_id)) {
            stats_record_msg(stats, t_ns);
            if (!quiet) {
                printf("t=%" PRIu64 "ns len=%u set=0x%02x id=0x%02x hex=",
                       t_ns, frame_len, cmd_set, cmd_id);
                size_t dump = frame_len < 24 ? frame_len : 24;
                for (size_t k = 0; k < dump; k++) printf("%02x", buf[i + k]);
                putchar('\n');
            }
        }
        i += frame_len - 1;
    }
}

/* ---- 7. Process memory copy helpers ---- */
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

/* ---- 8. Seize & cleanly detach all threads ---- */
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

static void detach_all_threads(tid_table_t *tbl) {
    for (size_t i = 0; i < tbl->count; i++) {
        tid_state_t *st = &tbl->entries[i];
        if (!st->attached) continue;

        /* Request a ptrace-stop if the thread is currently running */
        if (ptrace(PTRACE_INTERRUPT, st->tid, 0, 0) < 0 && errno == ESRCH) {
            st->attached = false;
            continue;
        }

        /* Bounded poll for a ptrace-stop (up to ~100ms) so shutdown cannot hang */
        int status = 0;
        pid_t w = -1;
        struct timespec req = { .tv_sec = 0, .tv_nsec = 5 * 1000 * 1000 }; /* 5ms */
        for (int attempt = 0; attempt < 20; attempt++) {
            w = waitpid(st->tid, &status, __WALL | WNOHANG);
            if (w != 0) break;
            nanosleep(&req, NULL);
        }
        if (w < 0) {
            /* Already stopped or exited; attempt detach anyway */
            ptrace(PTRACE_DETACH, st->tid, 0, 0);
            st->attached = false;
            continue;
        }
        if (w == 0) {
            /* Timed out waiting for stop; best-effort detach */
            ptrace(PTRACE_DETACH, st->tid, 0, 0);
            st->attached = false;
            continue;
        }

        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            st->attached = false;
            continue;
        }

        int fwd_sig = 0;
        if (WIFSTOPPED(status)) {
            int sig = WSTOPSIG(status);
            int event = (status >> 16) & 0xffff;
            if (event == 0 && !(sig & 0x80) && sig != SIGTRAP) {
                fwd_sig = sig;
            }
        }
        ptrace(PTRACE_DETACH, st->tid, 0, fwd_sig);
        st->attached = false;
    }
}

/* Returns: 1 = ENTRY, 0 = EXIT, -1 = unsupported (use fallback) */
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
    bool use_filter = false;
    bool quiet = false;
    uint8_t filter_set = 0, filter_id = 0;
    double report_interval_s = 2.0;
    unsigned int duration_s = 10; /* Dead-man's timer (0 = run until signal) */

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) proc_name = argv[++i];
        else if (strcmp(argv[i], "--mailbox") == 0 && i + 1 < argc) mailbox = argv[++i];
        else if (strcmp(argv[i], "--fd") == 0 && i + 1 < argc) explicit_fd = atoi(argv[++i]);
        else if (strcmp(argv[i], "--quiet") == 0) quiet = true;
        else if (strcmp(argv[i], "--cmd") == 0 && i + 1 < argc) {
            unsigned int s = 0, id = 0;
            if (sscanf(argv[++i], "%x:%x", &s, &id) == 2) {
                filter_set = (uint8_t)s;
                filter_id = (uint8_t)id;
                use_filter = true;
            }
        } else if (strcmp(argv[i], "--report") == 0 && i + 1 < argc) {
            report_interval_s = atof(argv[++i]);
        } else if (strcmp(argv[i], "--duration") == 0 && i + 1 < argc) {
            duration_s = (unsigned int)strtoul(argv[++i], NULL, 10);
        } else {
            fprintf(stderr,
                    "Usage: %s [--name <comm>] [--mailbox <@/duss/mb/...>] [--fd <n>] "
                    "[--cmd <set:id>] [--report <sec>] [--duration <sec>] [--quiet]\n",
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

    tid_table_t tids;
    memset(&tids, 0, sizeof(tids));
    seed_all_threads(pid, &tids);
    if (tids.count == 0) {
        fprintf(stderr, "error: failed to PTRACE_SEIZE any thread of PID %d\n", pid);
        return 1;
    }

    if (duration_s > 0) alarm(duration_s);

    static uint8_t payload_buf[MAX_PAYLOAD_COPY];
    stats_t stats;
    stats_init(&stats);
    uint64_t last_report_ns = now_ns();
    int syscall_info_supported = -1; /* -1 = unknown, 0 = no, 1 = yes */

    while (!g_stop) {
        int status = 0;
        pid_t w = waitpid(-1, &status, __WALL);
        if (w < 0) {
            if (errno == EINTR) continue;
            break;
        }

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
                /* Syscall-stop (entry or exit) */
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
                        uint64_t t_entry = now_ns();
                        uint64_t nr = regs.regs[8];
                        int fd = (int)regs.regs[0];
                        st->nr = nr;
                        st->fd = fd;
                        st->cap_kind = CAP_NONE;
                        st->t_entry_ns = t_entry;

                        if (fd == target_fd) {
                            if (nr == __NR_sendto || nr == __NR_write) {
                                st->cap_kind = CAP_CONTIG;
                                st->buf_ptr = (uintptr_t)regs.regs[1];
                                st->len = (size_t)regs.regs[2];
                            } else if (nr == __NR_writev) {
                                st->cap_kind = CAP_IOV;
                                st->iov_ptr = (uintptr_t)regs.regs[1];
                                st->iov_cnt = (size_t)regs.regs[2];
                            } else if (nr == __NR_sendmsg) {
                                struct msghdr msg;
                                ssize_t mg = read_tracee_mem(w, (uintptr_t)regs.regs[1], &msg, sizeof(msg));
                                if (mg == (ssize_t)sizeof(msg)) {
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
                }

                /* Resume tracee BEFORE parsing/printing to minimize stop latency */
                ptrace(PTRACE_SYSCALL, w, 0, 0);

                if (captured_len > 0) {
                    parse_duss_buffer(payload_buf, captured_len, filter_set, filter_id,
                                      use_filter, quiet, &stats, captured_ts);
                }
            } else if (event == PTRACE_EVENT_CLONE) {
                /* Child's initial PTRACE_EVENT_STOP will be caught by waitpid */
                ptrace(PTRACE_SYSCALL, w, 0, 0);
            } else if (event == PTRACE_EVENT_STOP) {
                /* PTRACE_INTERRUPT or group-stop: never forward sig */
                ptrace(PTRACE_SYSCALL, w, 0, 0);
            } else {
                int fwd_sig = (sig == SIGTRAP) ? 0 : sig;
                ptrace(PTRACE_SYSCALL, w, 0, fwd_sig);
            }
        }

        uint64_t now = now_ns();
        if (report_interval_s > 0.0 && (double)(now - last_report_ns) / 1e9 >= report_interval_s) {
            stats_print(&stats);
            last_report_ns = now;
        }
    }

    stats_print(&stats);
    detach_all_threads(&tids);
    return 0;
}