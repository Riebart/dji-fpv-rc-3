#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "rc_proto.h"
#include "rc3_input/rc3_nrf_frame.h"

#define SLOT_SIZE 4096u
#define FRAME_LEN 20u
#define FRAME_SOF 0x96u
#define BUF_CAP   (SLOT_SIZE * 4u)

static volatile sig_atomic_t g_running = 1;
static unsigned long long g_other0_skipped = 0;

static void handle_sig(int sig) {
    (void)sig;
    g_running = 0;
}

static uint32_t bits_lsb(const uint8_t *buf, unsigned start, unsigned width) {
    uint32_t val = 0;
    for (unsigned i = 0; i < width; i++) {
        unsigned pos = start + i;
        if ((buf[pos >> 3] >> (pos & 7)) & 1u) {
            val |= 1u << i;
        }
    }
    return val;
}

static uint8_t calc_checksum(const uint8_t *frame) {
    uint32_t sum = 0;
    for (size_t i = 4; i < FRAME_LEN; i++) {
        sum += frame[i];
    }
    return (uint8_t)(sum & 0xFFu);
}

static int write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static void emit_frame(const rc_frame_out_t *out, int json_mode) {
    if (json_mode) {
        printf(
            "{\"seq\":%llu,\"chk_ok\":%u,\"roll\":%u,\"pitch\":%u,"
            "\"throttle\":%u,\"yaw\":%u,\"wheel\":%u,\"r_3pos_raw\":%u,"
            "\"r_shoulder\":%u,\"l_3pos\":%u,\"l_shoulder\":%u}\n",
            (unsigned long long)out->seq,
            (unsigned)out->chk_ok,
            (unsigned)out->roll,
            (unsigned)out->pitch,
            (unsigned)out->throttle,
            (unsigned)out->yaw,
            (unsigned)out->wheel,
            (unsigned)out->r_3pos_raw,
            (unsigned)out->r_shoulder,
            (unsigned)out->l_3pos,
            (unsigned)out->l_shoulder
        );
        fflush(stdout);
    } else {
        (void)write_all(STDOUT_FILENO, out, sizeof(*out));
    }
}

static void process_buffer(
    uint8_t *buf,
    size_t *len,
    uint64_t *seq,
    int json_mode,
    int strict_chk,
    int include_bad_chk
) {
    size_t i = 0;
    while (i + FRAME_LEN <= *len) {
        if (buf[i] != FRAME_SOF || buf[i + 1] != FRAME_LEN) {
            i++;
            continue;
        }

        const uint8_t *fr = buf + i;

        /* The non-channel "other0" record shares this envelope; it must never reach a consumer
         * as channel data, whatever the checksum flags say. */
        if (rc3_nrf_is_other0(fr)) {
            g_other0_skipped++;
            i += FRAME_LEN;
            continue;
        }

        uint8_t chk_ok = (calc_checksum(fr) == fr[3]) ? 1u : 0u;

        if (!chk_ok && strict_chk) {
            i++;
            continue;
        }
        if (!chk_ok && !include_bad_chk) {
            i++;
            continue;
        }

        const uint8_t *payload = fr + 4;
        uint8_t sw = fr[19];

        rc_frame_out_t out;
        memset(&out, 0, sizeof(out));
        out.seq        = (*seq)++;
        out.roll       = bits_lsb(payload, 32, 11);
        out.pitch      = bits_lsb(payload, 43, 11);
        out.throttle   = bits_lsb(payload, 54, 11);
        out.yaw        = bits_lsb(payload, 65, 11);
        out.wheel      = bits_lsb(payload, 76, 11);
        out.r_3pos_raw = (uint8_t)(fr[18] & 0x0Cu);
        out.r_shoulder = (uint8_t)((sw & 0x01u) ? 1u : 0u);
        out.l_3pos     = (uint8_t)((sw & 0x0Cu) >> 2);
        out.l_shoulder = (uint8_t)((sw & 0x10u) ? 1u : 0u);
        out.chk_ok     = chk_ok;

        emit_frame(&out, json_mode);
        i += FRAME_LEN;
    }

    if (i > 0 && i < *len) {
        memmove(buf, buf + i, *len - i);
        *len -= i;
    } else if (i == *len) {
        *len = 0;
    }
}

static void usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s [-j] [-s] [-b] [-t TIMEOUT_MS] [device_path]\n"
        "  -j           Output compact JSONL instead of binary struct\n"
        "  -s           Strict checksum (drop bad checksum frames)\n"
        "  -b           Include bad checksum frames (default drops them)\n"
        "  -t MS        poll() timeout in ms (default: 1000)\n"
        "  device_path  Defaults to /dev/slave_nrf52810_rx\n"
        "Non-channel 'other0' records are always skipped (count printed to stderr on exit).\n",
        prog
    );
}

int main(int argc, char **argv) {
    int json_mode = 0;
    int strict_chk = 0;
    int include_bad_chk = 0;
    int timeout_ms = 1000;
    const char *dev_path = "/dev/slave_nrf52810_rx";

    int opt;
    while ((opt = getopt(argc, argv, "jsbt:h")) != -1) {
        switch (opt) {
            case 'j': json_mode = 1; break;
            case 's': strict_chk = 1; break;
            case 'b': include_bad_chk = 1; break;
            case 't': timeout_ms = atoi(optarg); break;
            case 'h':
            default:
                usage(argv[0]);
                return (opt == 'h') ? 0 : 1;
        }
    }
    if (optind < argc) {
        dev_path = argv[optind];
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_sig;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    int fd = open(dev_path, O_RDONLY | O_NONBLOCK);
    if (fd < 0) {
        perror("open");
        return 1;
    }

    struct stat st;
    int is_reg = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) ? 1 : 0;

    uint8_t *ring = (uint8_t *)malloc(BUF_CAP);
    if (!ring) {
        close(fd);
        return 1;
    }

    size_t ring_len = 0;
    uint64_t seq = 0;

    while (g_running) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        int pr = poll(&pfd, 1, timeout_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            perror("poll");
            break;
        }
        if (pr == 0) {
            continue;
        }
        if (pfd.revents & (POLLERR | POLLNVAL)) {
            fprintf(stderr, "poll error on %s\n", dev_path);
            break;
        }

        if (pfd.revents & POLLIN) {
            for (;;) {
                if (ring_len == BUF_CAP) {
                    /* Keep tail window to search for next SOF */
                    memmove(ring, ring + (BUF_CAP - FRAME_LEN), FRAME_LEN);
                    ring_len = FRAME_LEN;
                }
                ssize_t n = read(fd, ring + ring_len, BUF_CAP - ring_len);
                if (n > 0) {
                    ring_len += (size_t)n;
                    process_buffer(ring, &ring_len, &seq, json_mode, strict_chk, include_bad_chk);
                } else if (n == 0) {
                    if (is_reg) {
                        g_running = 0;
                    }
                    break;
                } else {
                    if (errno == EINTR) continue;
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    perror("read");
                    g_running = 0;
                    break;
                }
            }
        }
    }

    if (g_other0_skipped > 0) {
        fprintf(stderr, "gfsk_rc_decode: skipped %llu non-channel other0 record(s)\n", g_other0_skipped);
    }

    free(ring);
    close(fd);
    return 0;
}
