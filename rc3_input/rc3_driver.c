#define _GNU_SOURCE
#include "rc3_input.h"
#include "../rc_proto.h"

#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }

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

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
    signal(SIGALRM, on_sig);
    if (duration_s > 0) alarm(duration_s);

    rc3_handle_t *h = rc3_start(NULL);
    if (!h) {
        fprintf(stderr, "error: failed to start rc3_input\n");
        return 1;
    }

    struct timespec slp = { .tv_sec = 0, .tv_nsec = 1000 * 1000 }; /* 1ms poll */
    rc3_state_t st;
    while (!g_stop) {
        if (rc3_poll(h, &st)) {
            if (jsonl) {
                printf("{\"t_ns\":%" PRIu64 ",\"roll\":%u,\"pitch\":%u,\"throttle\":%u,"
                       "\"yaw\":%u,\"wheel\":%u,\"sw1\":%u,\"sw2\":%u}\n",
                       st.t_ns, st.roll, st.pitch, st.throttle, st.yaw, st.wheel,
                       st.sw1, st.sw2);
                fflush(stdout);
            } else {
                rc_frame_out_t out;
                memset(&out, 0, sizeof(out));
                out.t_ns      = st.t_ns;
                out.roll      = st.roll;
                out.pitch     = st.pitch;
                out.throttle  = st.throttle;
                out.yaw       = st.yaw;
                out.wheel     = st.wheel;
                out.sw_r3     = (uint8_t)(st.sw2 & 0x0c);
                out.sw_rsh    = (uint8_t)(st.sw1 & 0x01);
                out.sw_l3     = (uint8_t)((st.sw1 & 0x0c) >> 2);
                out.sw_lsh    = (uint8_t)(st.sw1 & 0x10);
                out.chk_ok    = 1;
                if (fwrite(&out, sizeof(out), 1, stdout) != 1) break;
                fflush(stdout);
            }
        } else {
            nanosleep(&slp, NULL);
        }
    }

    rc3_stop(h);
    return 0;
}
