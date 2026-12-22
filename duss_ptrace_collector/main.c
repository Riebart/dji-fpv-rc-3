#include "duss_tap.h"
#include "anomaly.h"

#include <elf.h>
#ifndef NT_PRSTATUS
#define NT_PRSTATUS 1
#endif
#include <errno.h>
#include <linux/ptrace.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#if !defined(__aarch64__)
#error "This register layout targets aarch64."
#endif

#ifndef PTRACE_EVENT_STOP
#define PTRACE_EVENT_STOP 128
#endif

static volatile sig_atomic_t g_stop = 0;
static anomaly_t g_anom;

static void handle_sig(int sig) {
    (void)sig;
    g_stop = 1;
}

int main(int argc, char **argv) {
    const char *proc_name = "dji_gfsk_agent";
    const char *mailbox = "@/duss/mb/0xe03";
    const char *nrf_dev = "/dev/slave_nrf52810_rx";
    tap_mode_t mode = MODE_DUSS_SEND;
    int explicit_fd = -1;
    bool quiet = false;
    size_t raw_dump_len = 0;
    double report_interval_s = 2.0;
    double expected_hz = 199.0;
    double prune_after_s = 1.0;
    unsigned int duration_s = 10; /* Dead-man's timer (0 = run until signal) */
    bool anomaly_on = true;
    unsigned int anomaly_jump = 0;   /* 0 = default (200 counts) */
    unsigned int anomaly_axes = 0;   /* 0 = default (3 of roll/pitch/wheel) */
    unsigned int anomaly_settle = 0; /* 0 = default (3 frames) */

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) proc_name = argv[++i];
        else if (strcmp(argv[i], "--mailbox") == 0 && i + 1 < argc) mailbox = argv[++i];
        else if (strcmp(argv[i], "--read-nrf") == 0) mode = MODE_NRF_READ;
        else if (strcmp(argv[i], "--nrf-dev") == 0 && i + 1 < argc) {
            mode = MODE_NRF_READ;
            nrf_dev = argv[++i];
        }
        else if (strcmp(argv[i], "--raw-dump") == 0 && i + 1 < argc) {
            raw_dump_len = (size_t)strtoul(argv[++i], NULL, 10);
            if (raw_dump_len > MAX_PAYLOAD_COPY) raw_dump_len = MAX_PAYLOAD_COPY;
        }
        else if (strcmp(argv[i], "--fd") == 0 && i + 1 < argc) explicit_fd = atoi(argv[++i]);
        else if (strcmp(argv[i], "--quiet") == 0) quiet = true;
        else if (strcmp(argv[i], "--report") == 0 && i + 1 < argc) report_interval_s = atof(argv[++i]);
        else if (strcmp(argv[i], "--expected-hz") == 0 && i + 1 < argc) expected_hz = atof(argv[++i]);
        else if (strcmp(argv[i], "--prune-after") == 0 && i + 1 < argc) prune_after_s = atof(argv[++i]);
        else if (strcmp(argv[i], "--no-anomaly") == 0) anomaly_on = false;
        else if (strcmp(argv[i], "--anomaly-jump") == 0 && i + 1 < argc) {
            anomaly_jump = (unsigned int)strtoul(argv[++i], NULL, 10);
        }
        else if (strcmp(argv[i], "--anomaly-axes") == 0 && i + 1 < argc) {
            anomaly_axes = (unsigned int)strtoul(argv[++i], NULL, 10);
        }
        else if (strcmp(argv[i], "--anomaly-settle") == 0 && i + 1 < argc) {
            anomaly_settle = (unsigned int)strtoul(argv[++i], NULL, 10);
        }
        else if (strcmp(argv[i], "--duration") == 0 && i + 1 < argc) {
            duration_s = (unsigned int)strtoul(argv[++i], NULL, 10);
        } else {
            fprintf(stderr,
                    "Usage: %s [--name <comm>] [--mailbox <@/duss/mb/...>] [--read-nrf] [--nrf-dev <path>] "
                    "[--raw-dump <max_bytes>] [--fd <n>] [--report <sec>] [--expected-hz <hz>] "
                    "[--prune-after <sec>] [--duration <sec>] [--quiet] "
                    "[--no-anomaly] [--anomaly-jump <counts>] [--anomaly-axes <1-3>] "
                    "[--anomaly-settle <frames>]\n",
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
        if (mode == MODE_NRF_READ) {
            target_fd = find_fd_for_path(pid, nrf_dev);
            if (target_fd < 0) {
                fprintf(stderr, "error: device '%s' not found in /proc/%d/fd\n", nrf_dev, pid);
                return 1;
            }
        } else {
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
    }

    if (mode == MODE_NRF_READ) {
        fprintf(stderr, "target: pid=%d (%s) mode=read-nrf dev=%s fd=%d raw_dump=%zu\n",
                pid, proc_name, nrf_dev, target_fd, raw_dump_len);
    } else {
        fprintf(stderr, "target: pid=%d (%s) mode=duss-send mailbox=%s inode=%s fd=%d raw_dump=%zu\n",
                pid, proc_name, mailbox, inode[0] ? inode : "manual", target_fd, raw_dump_len);
    }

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
    raw_ring_t raw_ring;
    memset(&out_ring, 0, sizeof(out_ring));
    memset(&raw_ring, 0, sizeof(raw_ring));

    if (raw_dump_len > 0) {
        if (!raw_ring_init(&raw_ring, RAW_RING_CAP)) {
            fprintf(stderr, "error: failed to start raw dump writer thread\n");
            return 1;
        }
    } else if (!quiet) {
        if (!out_ring_init(&out_ring)) {
            fprintf(stderr, "error: failed to start output writer thread\n");
            return 1;
        }
    }

    tid_table_t tids;
    memset(&tids, 0, sizeof(tids));
    seed_all_threads(pid, &tids);
    if (tids.count == 0) {
        fprintf(stderr, "error: failed to PTRACE_SEIZE any thread of PID %d\n", pid);
        out_ring_shutdown(&out_ring);
        raw_ring_shutdown(&raw_ring);
        return 1;
    }

    if (duration_s > 0) alarm(duration_s);

    static uint8_t payload_buf[MAX_PAYLOAD_COPY];
    stats_t stats;
    stats_init(&stats);

    anomaly_init(&g_anom, stderr);
    anomaly_configure(&g_anom, (uint16_t)anomaly_jump, (uint8_t)anomaly_axes, anomaly_settle);
    g_anom.enabled = anomaly_on && raw_dump_len == 0;
    stats.anom = g_anom.enabled ? &g_anom : NULL;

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
                uint32_t captured_ret = 0;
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
                            if (mode == MODE_NRF_READ) {
                                if (nr == __NR_read) {
                                    st->saw_target_fd = true;
                                    st->cap_kind = CAP_CONTIG;
                                    st->buf_ptr = (uintptr_t)regs.regs[1];
                                    st->len = (size_t)regs.regs[2];
                                }
                            } else {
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
                        }
                        st->in_syscall = true;
                    } else {
                        int64_t ret = (int64_t)regs.regs[0];
                        if (st->cap_kind != CAP_NONE) {
                            if (ret < 0) {
                                stats.failed_syscalls++;
                            } else if (ret > 0) {
                                stats.syscall_events++;
                                captured_ret = (uint32_t)ret;
                                size_t limit = (size_t)ret;
                                if (raw_dump_len > 0) {
                                    if (limit > raw_dump_len) limit = raw_dump_len;
                                } else if (mode == MODE_NRF_READ && limit > NRF_COPY_LEN) {
                                    limit = NRF_COPY_LEN;
                                }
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
                                    captured_ts = (mode == MODE_NRF_READ) ? t_stop : st->t_entry_ns;
                                }
                            }
                        }
                        st->cap_kind = CAP_NONE;
                        st->in_syscall = false;
                    }
                } else if (st && syscall_info_supported == 0) {
                    st->in_syscall = !st->in_syscall;
                    st->cap_kind = CAP_NONE;
                }

                /* Resume tracee BEFORE decoding/enqueuing to minimize stop latency */
                ptrace(PTRACE_SYSCALL, w, 0, 0);
                stats_record_stop(&stats, now_ns() - t_stop);

                if (captured_len > 0) {
                    if (raw_dump_len > 0) {
                        stats_record_msg(&stats, captured_ts, 0, false);
                        raw_ring_try_push(&raw_ring, captured_ts, captured_ret,
                                          payload_buf, (uint32_t)captured_len);
                    } else if (mode == MODE_NRF_READ) {
                        anomaly_note_read(&g_anom, captured_ret);
                        parse_nrf_read_buffer(payload_buf, captured_len, quiet, &stats,
                                              &out_ring, captured_ts);
                    } else {
                        parse_duss_rc_datagram(payload_buf, captured_len, quiet, &stats,
                                               &out_ring, captured_ts);
                    }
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
            uint64_t dropped = (raw_dump_len > 0) ? raw_ring_dropped(&raw_ring) : out_ring_dropped(&out_ring);
            stats_print(&stats, dropped, expected_hz, true);
            last_report_ns = now;
        }
    }

    detach_all_threads(&tids);
    uint64_t dropped = (raw_dump_len > 0) ? raw_ring_dropped(&raw_ring) : out_ring_dropped(&out_ring);
    stats_print(&stats, dropped, expected_hz, false);
    anomaly_flush(&g_anom);
    anomaly_print_summary(&g_anom);
    out_ring_shutdown(&out_ring);
    raw_ring_shutdown(&raw_ring);
    return 0;
}
