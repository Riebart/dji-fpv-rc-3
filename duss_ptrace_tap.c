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
#include <math.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if !defined(__aarch64__)
#error "This register layout targets aarch64 (adjust orig_x86_64/regs for other ABIs)."
#endif

#ifndef PTRACE_O_TRACESYSGOOD
#define PTRACE_O_TRACESYSGOOD 0x00000001
#endif

#define MAX_PAYLOAD_COPY 4096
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
                if (n > 0 && strstr(cmd, target_name) != NULL) {
                    match = true;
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

/* ---- 2. Resolve mailbox socket inode from /proc/net/unix ---- */
static bool find_unix_inode_for_name(const char *abstract_name, char *out_ino, size_t out_sz) {
    FILE *f = fopen("/proc/net/unix", "r");
    if (!f) return false;

    char line[512];
    bool ok = false;
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, abstract_name) != NULL) {
            /* Format: Num RefCount Protocol Flags Type St Inode Path */
            char *tok = strtok(line, " \t\r\n");
            int col = 0;
            while (tok) {
                if (col == 6) {
                    snprintf(out_ino, out_sz, "%s", tok);
                    ok = true;
                    break;
                }
                tok = strtok(NULL, " \t\r\n");
                col++;
            }
            if (ok) break;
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
        char linkpath[300], target[256];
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

/* ---- 4. Jitter & benchmark stats ---- */
typedef struct {
    uint64_t count;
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
        if (dt < s->min_dt_ns) s->min_dt_ns = dt;
        if (dt > s->max_dt_ns) s->max_dt_ns = dt;
        s->sum_dt_ns += dt;

        uint64_t n = s->count - 1;
        double delta = (double)dt - s->mean_dt_ns;
        s->mean_dt_ns += delta / (double)n;
        double delta2 = (double)dt - s->mean_dt_ns;
        s->m2_dt_ns += delta * delta2;

        s->dt_ring[s->dt_ring_idx] = dt;
        s->dt_ring_idx = (s->dt_ring_idx + 1) % RING_CAP;
        if (s->dt_ring_len < RING_CAP) s->dt_ring_len++;
    }
    s->last_msg_ns = t_ns;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

static void stats_print(const stats_t *s) {
    uint64_t elapsed_ns = now_ns() - s->start_ns;
    double elapsed_s = elapsed_ns > 0 ? (double)elapsed_ns / 1e9 : 1e-9;
    double hz = (double)s->count / elapsed_s;

    double avg_dt_ms = 0.0, min_dt_ms = 0.0, max_dt_ms = 0.0, std_dt_ms = 0.0, p99_dt_ms = 0.0;
    if (s->count > 1 && s->min_dt_ns != UINT64_MAX) {
        avg_dt_ms = (double)s->sum_dt_ns / (double)(s->count - 1) / 1e6;
        min_dt_ms = (double)s->min_dt_ns / 1e6;
        max_dt_ms = (double)s->max_dt_ns / 1e6;
        double var = s->m2_dt_ns / (double)(s->count - 1);
        std_dt_ms = sqrt(var > 0 ? var : 0.0) / 1e6;

        if (s->dt_ring_len > 0) {
            uint64_t *tmp = malloc(s->dt_ring_len * sizeof(uint64_t));
            if (tmp) {
                memcpy(tmp, s->dt_ring, s->dt_ring_len * sizeof(uint64_t));
                qsort(tmp, s->dt_ring_len, sizeof(uint64_t), cmp_u64);
                size_t idx = (size_t)floor(0.99 * (double)(s->dt_ring_len - 1));
                p99_dt_ms = (double)tmp[idx] / 1e6;
                free(tmp);
            }
        }
    }

    double avg_copy_us = s->copy_samples ? ((double)s->sum_copy_ns / (double)s->copy_samples) / 1e3 : 0.0;
    double max_copy_us = (double)s->max_copy_ns / 1e3;

    fprintf(stderr,
            "\n[bench] msgs=%" PRIu64 " rate=%.2fHz elapsed=%.2fs | "
            "dt(ms) min=%.3f avg=%.3f p99=%.3f max=%.3f jitter_sd=%.3f | "
            "vm_readv avg=%.2fus max=%.2fus\n",
            s->count, hz, elapsed_s,
            min_dt_ms, avg_dt_ms, p99_dt_ms, max_dt_ms, std_dt_ms,
            avg_copy_us, max_copy_us);
}

/* ---- 5. DUSS frame parser (SOF 0x55 + len + cmd_set/cmd_id filter) ---- */
static void parse_duss_buffer(const uint8_t *buf, size_t len,
                              uint8_t filter_set, uint8_t filter_id,
                              bool use_filter, stats_t *stats, uint64_t t_ns) {
    for (size_t i = 0; i + 5 < len; i++) {
        if (buf[i] != DUSS_SOF) continue;
        uint8_t ver_len = buf[i + 1];
        /* DUSS v1 header typically has length in low 10 bits or byte 1/2;
           conservative sanity check for embedded frames */
        uint16_t frame_len = (uint16_t)(ver_len & 0x3f);
        if (frame_len < 6 || i + frame_len > len) {
            frame_len = buf[i + 2];
            if (frame_len < 6 || i + frame_len > len) continue;
        }

        uint8_t cmd_set = buf[i + 3];
        uint8_t cmd_id  = buf[i + 4];
        if (!use_filter || (cmd_set == filter_set && cmd_id == filter_id)) {
            stats_record_msg(stats, t_ns);
            printf("t=%" PRIu64 "ns len=%u set=0x%02x id=0x%02x",
                   t_ns, frame_len, cmd_set, cmd_id);
            size_t dump = frame_len < 24 ? frame_len : 24;
            printf(" hex=");
            for (size_t k = 0; k < dump; k++) printf("%02x", buf[i + k]);
            putchar('\n');
        }
        i += frame_len - 1;
    }
}

/* ---- 6. Process memory copy helper ---- */
static ssize_t read_tracee_mem(pid_t tid, uintptr_t remote_addr, void *dst, size_t len) {
    if (len == 0) return 0;
    if (len > MAX_PAYLOAD_COPY) len = MAX_PAYLOAD_COPY;

    struct iovec local = { .iov_base = dst, .iov_len = len };
    struct iovec remote = { .iov_base = (void *)remote_addr, .iov_len = len };
    ssize_t n = process_vm_readv(tid, &local, 1, &remote, 1, 0);
    if (n >= 0) return n;

    /* Fallback to PTRACE_PEEKDATA if process_vm_readv is blocked */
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

int main(int argc, char **argv) {
    const char *proc_name = "dji_gfsk_agent";
    const char *mailbox = "@/duss/mb/0xe03";
    int explicit_fd = -1;
    bool use_filter = false;
    uint8_t filter_set = 0, filter_id = 0;
    double report_interval_s = 2.0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) proc_name = argv[++i];
        else if (strcmp(argv[i], "--mailbox") == 0 && i + 1 < argc) mailbox = argv[++i];
        else if (strcmp(argv[i], "--fd") == 0 && i + 1 < argc) explicit_fd = atoi(argv[++i]);
        else if (strcmp(argv[i], "--cmd") == 0 && i + 1 < argc) {
            unsigned int s = 0, id = 0;
            if (sscanf(argv[++i], "%x:%x", &s, &id) == 2) {
                filter_set = (uint8_t)s;
                filter_id = (uint8_t)id;
                use_filter = true;
            }
        } else if (strcmp(argv[i], "--report") == 0 && i + 1 < argc) {
            report_interval_s = atof(argv[++i]);
        } else {
            fprintf(stderr,
                    "Usage: %s [--name <comm>] [--mailbox <@/duss/mb/...>] [--fd <n>] [--cmd <set:id>] [--report <sec>]\n",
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

    struct sigaction sa = { .sa_handler = handle_sig };
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    if (ptrace(PTRACE_SEIZE, pid, 0, PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACECLONE) < 0) {
        perror("PTRACE_SEIZE");
        return 1;
    }
    if (ptrace(PTRACE_INTERRUPT, pid, 0, 0) < 0) {
        perror("PTRACE_INTERRUPT");
        ptrace(PTRACE_DETACH, pid, 0, 0);
        return 1;
    }

    stats_t stats;
    stats_init(&stats);
    uint64_t last_report_ns = now_ns();

    while (!g_stop) {
        int status = 0;
        pid_t w = waitpid(-1, &status, __WALL);
        if (w < 0) {
            if (errno == EINTR) continue;
            break;
        }

        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            if (w == pid) break;
            continue;
        }

        if (WIFSTOPPED(status)) {
            int sig = WSTOPSIG(status);
            if (sig & 0x80) {
                /* Syscall stop */
                struct user_regs_struct regs;
                struct iovec io = { .iov_base = &regs, .iov_len = sizeof(regs) };
                if (ptrace(PTRACE_GETREGSET, w, (void *)NT_PRSTATUS, &io) == 0) {
                    uint64_t nr = regs.regs[8]; /* aarch64 x8 = syscall number */
                    int fd = (int)regs.regs[0];
                    uintptr_t buf_ptr = (uintptr_t)regs.regs[1];
                    size_t len = (size_t)regs.regs[2];

                    if ((nr == __NR_sendto || nr == __NR_write) && fd == target_fd && len > 0) {
                        uint8_t buf[MAX_PAYLOAD_COPY];
                        uint64_t t0 = now_ns();
                        ssize_t n = read_tracee_mem(w, buf_ptr, buf, len);
                        uint64_t t1 = now_ns();
                        if (n > 0) {
                            stats_record_copy(&stats, t1 - t0);
                            parse_duss_buffer(buf, (size_t)n, filter_set, filter_id,
                                              use_filter, &stats, t1);
                        }
                    }
                }
                ptrace(PTRACE_SYSCALL, w, 0, 0);
            } else {
                int event = (status >> 16) & 0xffff;
                if (event == PTRACE_EVENT_CLONE) {
                    unsigned long new_tid = 0;
                    if (ptrace(PTRACE_GETEVENTMSG, w, 0, &new_tid) == 0 && new_tid > 0) {
                        ptrace(PTRACE_SYSCALL, (pid_t)new_tid, 0, 0);
                    }
                }
                int fwd_sig = (sig == SIGTRAP) ? 0 : sig;
                ptrace(PTRACE_CONT, w, 0, fwd_sig);
            }
        }

        uint64_t now = now_ns();
        if ((double)(now - last_report_ns) / 1e9 >= report_interval_s) {
            stats_print(&stats);
            last_report_ns = now;
        }
    }

    stats_print(&stats);
    ptrace(PTRACE_DETACH, pid, 0, 0);
    return 0;
}
