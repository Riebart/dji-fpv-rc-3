#define _GNU_SOURCE
#include "rc3_input.h"
#include "rc3_proto_map.h"

#include <errno.h>
#include <stdio.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }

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

int main(int argc, char **argv) {
    bool jsonl = false;
    unsigned int duration_s = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-j") == 0) jsonl = true;
        else if (strcmp(argv[i], "--duration") == 0 && i + 1 < argc) {
            duration_s = (unsigned int)strtoul(argv[++i], NULL, 10);
        } else {
            fprintf(stderr, "Usage: %s [-j] [--duration <sec>]\n", argv[0]);
            return 2;
        }
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sig;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGALRM, &sa, NULL);
    if (duration_s > 0) alarm(duration_s);

    rc3_handle_t *h = rc3_start(NULL);
    if (!h) {
        fprintf(stderr, "error: failed to start rc3_input\n");
        return 1;
    }

    struct timespec slp = { .tv_sec = 0, .tv_nsec = 1000 * 1000 };
    rc3_state_t st;
    int rc = 0;
    while (!g_stop) {
        if (rc3_poll(h, &st) && st.connected) {
            rc_frame_out_t out;
            rc3_to_frame_out(&st, &out);
            if (jsonl) {
                char line[512];
                int n = rc3_frame_out_to_json(&out, line, sizeof(line));
                if (n > 0 && write_all(STDOUT_FILENO, line, (size_t)n) < 0) { rc = 1; break; }
            } else {
                if (write_all(STDOUT_FILENO, &out, sizeof(out)) < 0) { rc = 1; break; }
            }
        } else {
            nanosleep(&slp, NULL);
        }
    }

    /* Non-channel records are counted, never written to the channel stream */
    rc3_poll(h, &st);
    fprintf(stderr, "rc3_driver: frames=%llu bad=%llu other0=%llu unknown=%llu\n",
            (unsigned long long)st.frame_count, (unsigned long long)st.bad_frames,
            (unsigned long long)st.other_frames, (unsigned long long)st.unknown_frames);

    rc3_stop(h);
    return rc;
}
