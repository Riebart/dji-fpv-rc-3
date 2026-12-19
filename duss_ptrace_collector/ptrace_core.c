#include "duss_tap.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <linux/ptrace.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef PTRACE_O_TRACESYSGOOD
#define PTRACE_O_TRACESYSGOOD 0x00000001
#endif

tid_state_t *tid_table_get_or_add(tid_table_t *tbl, pid_t tid, bool *created) {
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

ssize_t read_tracee_mem(pid_t tid, uintptr_t remote_addr, void *dst, size_t len) {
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

size_t read_tracee_iov_payload(pid_t tid, uintptr_t iov_ptr, size_t iov_cnt,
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

bool seize_tid(pid_t tid, tid_table_t *tbl) {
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

void seed_all_threads(pid_t pid, tid_table_t *tbl) {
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

bool detach_single_tid(tid_state_t *st) {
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

    if (ptrace(PTRACE_DETACH, st->tid, 0, 0) == 0 || errno == ESRCH) {
        st->attached = false;
        return true;
    }
    fprintf(stderr, "warn: failed to cleanly detach tid %d (errno=%d)\n", st->tid, errno);
    return false;
}

void prune_idle_threads(tid_table_t *tbl) {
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

void detach_all_threads(tid_table_t *tbl) {
    for (size_t i = 0; i < tbl->count; i++) {
        detach_single_tid(&tbl->entries[i]);
    }
}

int query_syscall_direction(pid_t tid) {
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
