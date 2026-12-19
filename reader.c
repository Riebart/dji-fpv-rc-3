#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#include "rc_proto.h"

static ssize_t read_exact(int fd, void *dst, size_t len) {
    uint8_t *p = (uint8_t *)dst;
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, p + got, len - got);
        if (n == 0) {
            return (got == 0) ? 0 : -1; /* EOF or truncated trailing record */
        }
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        got += (size_t)n;
    }
    return (ssize_t)got;
}

int main(void) {
    rc_frame_out_t rec;
    for (;;) {
        ssize_t r = read_exact(STDIN_FILENO, &rec, sizeof(rec));
        if (r == 0) break;
        if (r < 0) {
            perror("read_exact");
            return 1;
        }
        printf(
            "seq=%llu chk=%u R=%u P=%u T=%u Y=%u W=%u r3=0x%02x rs=%u l3=%u ls=%u\n",
            (unsigned long long)rec.seq,
            (unsigned)rec.chk_ok,
            (unsigned)rec.roll,
            (unsigned)rec.pitch,
            (unsigned)rec.throttle,
            (unsigned)rec.yaw,
            (unsigned)rec.wheel,
            (unsigned)rec.r_3pos_raw,
            (unsigned)rec.r_shoulder,
            (unsigned)rec.l_3pos,
            (unsigned)rec.l_shoulder
        );
    }
    return 0;
}