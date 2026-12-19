#define _GNU_SOURCE
#include "../duss_tap.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); \
        g_fail++; \
    } \
} while (0)

/* Helper: pack an 11-bit LSB-first value into buf starting at bitstart */
static void pack_u11_lsb(uint8_t *buf, size_t len, int bitstart, uint16_t val) {
    for (int i = 0; i < 11; i++) {
        int bp = bitstart + i;
        size_t byte_idx = (size_t)(bp / 8);
        int bit_idx = bp % 8;
        if (byte_idx < len) {
            if ((val >> i) & 1u) {
                buf[byte_idx] |= (uint8_t)(1u << bit_idx);
            } else {
                buf[byte_idx] &= (uint8_t)~(1u << bit_idx);
            }
        }
    }
}

static void build_duss_frame(uint8_t out[DUSS_UPLINK_LEN], uint8_t seq,
                             uint16_t roll, uint16_t pitch, uint16_t throttle,
                             uint16_t yaw, uint16_t wheel,
                             uint8_t sw2, uint8_t sw1_raw) {
    memset(out, 0, DUSS_UPLINK_LEN);
    out[0] = DUSS_MAGIC_0;
    out[1] = DUSS_MAGIC_1;
    out[2] = DUSS_MAGIC_2;
    out[3] = DUSS_MAGIC_3;
    out[6] = 0x00;
    out[7] = DUSS_CLASS_RC;
    out[8] = DUSS_SENDER_LO;
    out[9] = DUSS_SENDER_HI;
    out[12] = seq;

    pack_u11_lsb(out, DUSS_UPLINK_LEN, BIT_ROLL, roll);
    pack_u11_lsb(out, DUSS_UPLINK_LEN, BIT_PITCH, pitch);
    pack_u11_lsb(out, DUSS_UPLINK_LEN, BIT_THROTTLE, throttle);
    pack_u11_lsb(out, DUSS_UPLINK_LEN, BIT_YAW, yaw);
    pack_u11_lsb(out, DUSS_UPLINK_LEN, BIT_WHEEL, wheel);

    out[34] = sw2;
    out[36] = sw1_raw;
}

static void test_duss_rejects_invalid(void) {
    stats_t st;
    stats_init(&st);
    out_ring_t ring;
    memset(&ring, 0, sizeof(ring));

    /* Too short */
    uint8_t short_buf[16] = { DUSS_MAGIC_0, DUSS_MAGIC_1, DUSS_MAGIC_2, DUSS_MAGIC_3 };
    parse_duss_rc_datagram(short_buf, sizeof(short_buf), true, &st, &ring, 1000);
    CHECK(st.count == 0 && st.non_rc_datagrams == 1, "short datagram rejected");

    /* Wrong magic (e.g. 0x55 V1 frame) */
    uint8_t v1_buf[DUSS_UPLINK_LEN];
    memset(v1_buf, 0, sizeof(v1_buf));
    v1_buf[0] = 0x55;
    parse_duss_rc_datagram(v1_buf, sizeof(v1_buf), true, &st, &ring, 2000);
    CHECK(st.count == 0 && st.non_rc_datagrams == 2, "0x55 V1 frame rejected");

    /* Wrong class */
    uint8_t bad_cls[DUSS_UPLINK_LEN];
    build_duss_frame(bad_cls, 1, 1024, 1024, 364, 1024, 1024, 0, 0);
    bad_cls[7] = 0x1d;
    parse_duss_rc_datagram(bad_cls, sizeof(bad_cls), true, &st, &ring, 3000);
    CHECK(st.count == 0 && st.non_rc_datagrams == 3, "wrong class rejected");

    /* Wrong sender */
    uint8_t bad_snd[DUSS_UPLINK_LEN];
    build_duss_frame(bad_snd, 1, 1024, 1024, 364, 1024, 1024, 0, 0);
    bad_snd[8] = 0x04;
    parse_duss_rc_datagram(bad_snd, sizeof(bad_snd), true, &st, &ring, 4000);
    CHECK(st.count == 0 && st.non_rc_datagrams == 4, "wrong sender rejected");
}

static void test_duss_decode_and_ring_capture(void) {
    stats_t st;
    stats_init(&st);

    /* Use out_ring struct without starting writer thread so we can inspect queued frames directly */
    out_ring_t ring;
    memset(&ring, 0, sizeof(ring));
    pthread_mutex_init(&ring.mtx, NULL);
    pthread_cond_init(&ring.cv, NULL);
    ring.started = true;

    uint8_t pkt[DUSS_UPLINK_LEN];
    build_duss_frame(pkt, 42, 364, 1684, 1024, 1500, 777, 0x80, 0x08 | 0x03);

    parse_duss_rc_datagram(pkt, sizeof(pkt), false, &st, &ring, 10000000ULL);
    CHECK(st.count == 1, "valid DUSS frame counted");
    CHECK(ring.head == 1 && ring.tail == 0, "frame pushed to ring");

    decoded_frame_t f = ring.buf[0];
    CHECK(f.t_ns == 10000000ULL, "timestamp preserved");
    CHECK(f.seq == 42, "seq decoded");
    CHECK(f.roll == 364, "roll 11-bit LSB decoded");
    CHECK(f.pitch == 1684, "pitch 11-bit LSB decoded");
    CHECK(f.throttle == 1024, "throttle 11-bit LSB decoded");
    CHECK(f.yaw == 1500, "yaw 11-bit LSB decoded");
    CHECK(f.wheel == 777, "wheel 11-bit LSB decoded");
    CHECK(f.sw2 == 0x80, "sw2 decoded");
    CHECK(f.sw1 == 0x08, "sw1 masked to 0x0c");
    CHECK(f.seq_gap == 0, "first frame has zero seq_gap");

    /* Cross-talk boundary check: max 11-bit (2047) on Yaw, 0 on Wheel, and vice versa */
    build_duss_frame(pkt, 43, 0, 2047, 0, 2047, 0, 0x40, 0x04);
    parse_duss_rc_datagram(pkt, sizeof(pkt), false, &st, &ring, 15000000ULL);
    f = ring.buf[1];
    CHECK(f.roll == 0 && f.pitch == 2047 && f.throttle == 0 && f.yaw == 2047 && f.wheel == 0,
          "alternating 0/2047 channels have zero bit-bleed");

    build_duss_frame(pkt, 44, 2047, 0, 2047, 0, 2047, 0x00, 0x00);
    parse_duss_rc_datagram(pkt, sizeof(pkt), false, &st, &ring, 20000000ULL);
    f = ring.buf[2];
    CHECK(f.roll == 2047 && f.pitch == 0 && f.throttle == 2047 && f.yaw == 0 && f.wheel == 2047,
          "inverse 2047/0 channels have zero bit-bleed");

    pthread_cond_destroy(&ring.cv);
    pthread_mutex_destroy(&ring.mtx);
}

static void test_stats_seq_gaps_and_jitter(void) {
    stats_t st;
    stats_init(&st);

    /* Normal 200 Hz cadence (5 ms = 5,000,000 ns) with uint8_t wraparound 254 -> 255 -> 0 -> 1 */
    uint8_t g0 = stats_record_msg(&st, 10000000ULL, 254);
    uint8_t g1 = stats_record_msg(&st, 15000000ULL, 255);
    uint8_t g2 = stats_record_msg(&st, 20000000ULL, 0);
    uint8_t g3 = stats_record_msg(&st, 25000000ULL, 1);
    CHECK(g0 == 0 && g1 == 0 && g2 == 0 && g3 == 0, "uint8_t seq wraparound has no false gap");
    CHECK(st.seq_gaps == 0 && st.missed_frames == 0, "no gaps recorded on clean wrap");
    CHECK(st.min_dt_ns == 5000000ULL && st.max_dt_ns == 5000000ULL, "constant 5ms dt min/max exact");

    /* Introduce a 3-frame gap: seq jumps 1 -> 5 (missed 2, 3, 4) */
    uint8_t g4 = stats_record_msg(&st, 45000000ULL, 5);
    CHECK(g4 == 3, "seq jump 1->5 reports gap=3");
    CHECK(st.seq_gaps == 1 && st.missed_frames == 3, "seq_gaps=1 and missed_frames=3");
    CHECK(st.max_dt_ns == 20000000ULL, "max_dt_ns updated to 20ms");
}

static void test_out_ring_overflow_nonblocking(void) {
    out_ring_t ring;
    memset(&ring, 0, sizeof(ring));
    pthread_mutex_init(&ring.mtx, NULL);
    pthread_cond_init(&ring.cv, NULL);
    ring.started = true; /* no consumer thread: force ring to fill */

    decoded_frame_t f;
    memset(&f, 0, sizeof(f));

    size_t pushed = 0;
    for (size_t i = 0; i < OUT_RING_CAP + 50; i++) {
        f.seq = (uint8_t)i;
        if (out_ring_try_push(&ring, &f)) pushed++;
    }

    CHECK(pushed == OUT_RING_CAP - 1, "ring holds exactly OUT_RING_CAP - 1 entries");
    CHECK(out_ring_dropped(&ring) == 51, "overflow drops excess frames without blocking");

    pthread_cond_destroy(&ring.cv);
    pthread_mutex_destroy(&ring.mtx);
}

static void test_proc_lookup_self(void) {
    /* Verify find_pid_by_name handles non-existent process gracefully */
    pid_t missing = find_pid_by_name("__definitely_not_a_real_process_99999__");
    CHECK(missing == -1, "find_pid_by_name returns -1 for missing process");

    /* Verify find_unix_inode_for_name handles missing abstract socket gracefully */
    char ino[64] = {0};
    bool ok = find_unix_inode_for_name("@/__nonexistent_duss_mailbox_99999__", ino, sizeof(ino));
    CHECK(!ok, "find_unix_inode_for_name returns false for missing socket");
}

int main(void) {
    test_duss_rejects_invalid();
    test_duss_decode_and_ring_capture();
    test_stats_seq_gaps_and_jitter();
    test_out_ring_overflow_nonblocking();
    test_proc_lookup_self();

    printf("unit tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
