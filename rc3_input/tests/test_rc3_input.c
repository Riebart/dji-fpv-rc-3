#define _GNU_SOURCE
#include "../rc3_input.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) g_pass++; \
    else { fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); g_fail++; } \
} while (0)

static void pack_u11_lsb(uint8_t *buf, size_t len, int bitstart, uint16_t val) {
    for (int i = 0; i < 11; i++) {
        int bp = bitstart + i;
        size_t b = (size_t)(bp / 8);
        int bit = bp % 8;
        if (b < len) {
            if ((val >> i) & 1u) buf[b] |= (uint8_t)(1u << bit);
            else buf[b] &= (uint8_t)~(1u << bit);
        }
    }
}

static void build_frame(uint8_t out[64], size_t off, uint8_t f4,
                        uint16_t r, uint16_t p, uint16_t t, uint16_t y, uint16_t w,
                        uint8_t sw18, uint8_t sw19, bool bad_chk) {
    memset(out, 0, 64);
    uint8_t *f = out + off;
    f[0] = 0x96; f[1] = 0x14; f[2] = 0x00; f[4] = f4;
    pack_u11_lsb(f + 4, 16, 32, r);
    pack_u11_lsb(f + 4, 16, 43, p);
    pack_u11_lsb(f + 4, 16, 54, t);
    pack_u11_lsb(f + 4, 16, 65, y);
    pack_u11_lsb(f + 4, 16, 76, w);
    f[18] = sw18; f[19] = sw19;
    uint8_t s = 0;
    for (int i = 5; i < 20; i++) s = (uint8_t)(s + f[i]);
    f[3] = bad_chk ? (uint8_t)(s ^ 0x55) : s;
}

static void test_decode_edge_cases(void) {
    uint8_t buf[64];
    rc3_state_t st;
    memset(&st, 0, sizeof(st));

    CHECK(!rc3_decode_nrf_frame(NULL, 64, 1, &st), "NULL buf rejected");
    CHECK(!rc3_decode_nrf_frame(buf, 64, 1, NULL), "NULL out rejected");
    CHECK(!rc3_decode_nrf_frame(buf, 19, 1, &st), "short len < 20 rejected");

    memset(buf, 0xaa, sizeof(buf));
    CHECK(!rc3_decode_nrf_frame(buf, sizeof(buf), 1, &st), "missing SOF rejected");

    /* Arbitrary offset resync (+7) */
    build_frame(buf, 7, 0x01, 1111, 1222, 1333, 1444, 1555, 0x08, 0x11, false);
    CHECK(rc3_decode_nrf_frame(buf, sizeof(buf), 777ULL, &st), "resync at arbitrary offset +7");
    CHECK(st.roll == 1111 && st.pitch == 1222 && st.throttle == 1333 &&
          st.yaw == 1444 && st.wheel == 1555, "resync +7 channels exact");
}

static void test_decode_and_crosstalk(void) {
    uint8_t buf[64];
    rc3_state_t st;

    /* Valid frame at offset 0 with frame[4] = 0x01 */
    build_frame(buf, 0, 0x01, 1684, 364, 1024, 1354, 694, 0x0c, 0x15, false);
    memset(&st, 0, sizeof(st));
    CHECK(rc3_decode_nrf_frame(buf, sizeof(buf), 123456ULL, &st), "decode offset 0 f[4]=1");
    CHECK(st.t_ns == 123456ULL && st.connected, "timestamp & connected");
    CHECK(st.roll == 1684 && st.pitch == 364 && st.throttle == 1024 &&
          st.yaw == 1354 && st.wheel == 694, "all 5 11-bit channels exact");
    CHECK(st.sw2 == 0x0c && st.sw1 == 0x15, "switch bytes preserved");

    /* Alternating 0 / 2047 cross-talk check on the bit extractor.  These values are outside the
     * stick range, so the decoder must refuse to hand them out as channel data. */
    uint16_t ch[5];
    build_frame(buf, 0, 0x01, 0, 2047, 0, 2047, 0, 0, 0, false);
    CHECK(rc3_nrf_classify(buf, ch) == RC3_REC_UNKNOWN, "0/2047 frame is not stick data");
    CHECK(ch[0] == 0 && ch[1] == 2047 && ch[2] == 0 && ch[3] == 2047 && ch[4] == 0, "zero bit-bleed 0/2047");
    CHECK(!rc3_decode_nrf_frame(buf, sizeof(buf), 200ULL, &st), "out-of-range frame not reported as channels");

    build_frame(buf, 0, 0x01, 2047, 0, 2047, 0, 2047, 0, 0, false);
    CHECK(rc3_nrf_classify(buf, ch) == RC3_REC_UNKNOWN, "2047/0 frame is not stick data");
    CHECK(ch[0] == 2047 && ch[1] == 0 && ch[2] == 2047 && ch[3] == 0 && ch[4] == 2047, "zero bit-bleed 2047/0");

    /* Extremes of the real range keep exact bit separation */
    build_frame(buf, 0, 0x01, 364, 1684, 364, 1684, 1684, 0, 0, false);
    CHECK(rc3_decode_nrf_frame(buf, sizeof(buf), 250ULL, &st), "364/1684 decoded");
    CHECK(st.roll == 364 && st.pitch == 1684 && st.throttle == 364 && st.yaw == 1684 && st.wheel == 1684,
          "zero bit-bleed 364/1684");
    build_frame(buf, 0, 0x01, 1684, 364, 1684, 364, 364, 0, 0, false);
    CHECK(rc3_decode_nrf_frame(buf, sizeof(buf), 300ULL, &st), "1684/364 decoded");
    CHECK(st.roll == 1684 && st.pitch == 364 && st.throttle == 1684 && st.yaw == 364 && st.wheel == 364,
          "zero bit-bleed 1684/364");

    /* Bad checksum rejected */
    build_frame(buf, 0, 0x01, 1024, 1024, 364, 1024, 1024, 0, 0, true);
    CHECK(!rc3_decode_nrf_frame(buf, sizeof(buf), 999ULL, &st), "bad checksum rejected");

    /* Offset +0x20 fallback */
    build_frame(buf, 0x20, 0x00, 500, 600, 700, 800, 900, 0x04, 0x08, false);
    CHECK(rc3_decode_nrf_frame(buf, sizeof(buf), 555ULL, &st), "decode offset +0x20");
    CHECK(st.roll == 500 && st.wheel == 900, "offset +0x20 channels exact");
}


/* Frames captured from a real controller (idle sticks); see the raw-dump analysis */
static const uint8_t REAL_IDLE[20] = {
    0x96, 0x14, 0x00, 0xe9, 0x00, 0x02, 0x00, 0x00, 0x00, 0x04,
    0x20, 0x5b, 0x00, 0x08, 0x40, 0x00, 0x0c, 0x00, 0x0c, 0x08
};
static const uint8_t REAL_OTHER0[20] = {
    0x96, 0x14, 0x00, 0x7e, 0x02, 0x02, 0x00, 0x01, 0x91, 0x90,
    0x26, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1c, 0xee, 0x2a, 0x00
};

static void slot_with(uint8_t out[64], size_t off, const uint8_t f[20]) {
    memset(out, 0, 64);
    memcpy(out + off, f, 20);
}

static void test_other0_never_becomes_channels(void) {
    uint8_t buf[64];
    rc3_state_t st, sentinel;
    memset(&st, 0, sizeof(st));
    st.roll = 1111; st.pitch = 2222; st.throttle = 333; st.yaw = 444; st.wheel = 555; st.t_ns = 42;
    sentinel = st;

    slot_with(buf, 0x20, REAL_OTHER0);
    CHECK(rc3_nrf_checksum_ok(REAL_OTHER0), "captured other0 record has a valid checksum");
    CHECK(rc3_decode_nrf_record(buf, sizeof(buf), 7, &st) == RC3_REC_OTHER, "other0 identified");
    CHECK(!rc3_decode_nrf_frame(buf, sizeof(buf), 7, &st), "other0 is not reported as a channel frame");
    CHECK(memcmp(&st, &sentinel, sizeof(st)) == 0, "other0 leaves the output state untouched");

    uint16_t ch[5];
    CHECK(rc3_nrf_classify(REAL_OTHER0, ch) == RC3_REC_OTHER && ch[0] == 145 && ch[2] == 0 && ch[4] == 0,
          "other0 would have decoded as roll 145, throttle/wheel 0");

    slot_with(buf, 0x20, REAL_IDLE);
    CHECK(rc3_decode_nrf_record(buf, sizeof(buf), 8, &st) == RC3_REC_STICK, "idle frame is a stick record");
    CHECK(st.roll == 1024 && st.pitch == 1024 && st.throttle == 364 && st.yaw == 1024 && st.wheel == 1024 &&
          st.sw2 == 0x0c && st.sw1 == 0x08 && st.connected, "idle frame decodes to centred sticks");

    /* Same envelope, same checksum, other signature bytes: only all four bytes make other0 */
    uint8_t f[20];
    memcpy(f, REAL_OTHER0, 20);
    f[4] = 0x01;
    CHECK(rc3_nrf_classify(f, NULL) == RC3_REC_UNKNOWN, "partial signature match is unknown, not stick");

    /* Frame with an unknown signature but in-range values still counts as stick data */
    uint8_t act[64];
    build_frame(act, 0x20, 0x01, 900, 1100, 500, 1000, 1300, 0x0c, 0x08, false);
    CHECK(rc3_decode_nrf_record(act, sizeof(act), 9, &st) == RC3_REC_STICK && st.roll == 900, "active stick frame (f[4]=1)");

    /* Checksum failures and missing frames are NONE */
    build_frame(act, 0x20, 0x01, 900, 1100, 500, 1000, 1300, 0x0c, 0x08, true);
    CHECK(rc3_decode_nrf_record(act, sizeof(act), 9, &st) == RC3_REC_NONE, "bad checksum is NONE");
    CHECK(rc3_decode_nrf_record(NULL, 64, 1, &st) == RC3_REC_NONE, "NULL buffer is NONE");
}

static void test_state_apply_hides_other_records(void) {
    rc3_state_t latest, dec;
    memset(&latest, 0, sizeof(latest));
    latest.last_stop_ns = 33; latest.max_stop_ns = 99; latest.attached_tids = 2;

    memset(&dec, 0, sizeof(dec));
    dec.roll = 1000; dec.pitch = 1100; dec.throttle = 500; dec.yaw = 1200; dec.wheel = 900;
    dec.sw1 = 0x08; dec.sw2 = 0x0c; dec.t_ns = 1000; dec.connected = true;
    rc3_state_apply(&latest, RC3_REC_STICK, &dec);
    CHECK(latest.frame_count == 1 && latest.roll == 1000 && latest.wheel == 900 && latest.connected, "first stick applied");
    CHECK(latest.last_stop_ns == 33 && latest.max_stop_ns == 99 && latest.attached_tids == 2, "telemetry preserved");

    /* A non-channel record carries wheel 0 / roll 145 if misread: it must change nothing */
    rc3_state_t other_dec;
    memset(&other_dec, 0, sizeof(other_dec));
    other_dec.roll = 145; other_dec.wheel = 0; other_dec.t_ns = 2000; other_dec.connected = true;
    rc3_state_t before = latest;
    rc3_state_apply(&latest, RC3_REC_OTHER, &other_dec);
    CHECK(latest.frame_count == before.frame_count, "other0 does not advance frame_count (rc3_poll stays stale)");
    CHECK(latest.roll == 1000 && latest.pitch == 1100 && latest.throttle == 500 && latest.yaw == 1200 &&
          latest.wheel == 900 && latest.t_ns == 1000 && latest.sw1 == 0x08 && latest.sw2 == 0x0c,
          "other0 leaves held stick values and timestamp alone");
    CHECK(latest.other_frames == 1 && latest.unknown_frames == 0 && latest.bad_frames == 0, "other0 only bumps its counter");

    rc3_state_apply(&latest, RC3_REC_UNKNOWN, &other_dec);
    CHECK(latest.unknown_frames == 1 && latest.frame_count == 1 && latest.roll == 1000, "unknown record only counts");
    rc3_state_apply(&latest, RC3_REC_NONE, &other_dec);
    CHECK(latest.bad_frames == 1 && latest.frame_count == 1 && latest.wheel == 900, "bad frame only counts");

    dec.roll = 1010; dec.t_ns = 3000;
    rc3_state_apply(&latest, RC3_REC_STICK, &dec);
    CHECK(latest.frame_count == 2 && latest.roll == 1010 && latest.other_frames == 1 &&
          latest.unknown_frames == 1 && latest.bad_frames == 1, "next stick frame applies and keeps counters");
}

static void test_one_hertz_stream(void) {
    /* 5 s at 200 Hz with one other0 record per second replacing a stick sample */
    rc3_state_t latest, dec;
    memset(&latest, 0, sizeof(latest));
    uint8_t buf[64];
    uint64_t sticks = 0, moved_bad = 0;
    for (int i = 0; i < 1000; i++) {
        if (i % 200 == 20) slot_with(buf, 0x20, REAL_OTHER0);
        else               slot_with(buf, 0x20, REAL_IDLE);
        memset(&dec, 0, sizeof(dec));
        rc3_rec_t rec = rc3_decode_nrf_record(buf, sizeof(buf), (uint64_t)i * 5000000ULL, &dec);
        rc3_state_apply(&latest, rec, &dec);
        if (rec == RC3_REC_STICK) sticks++;
        if (latest.roll != 1024 && latest.connected) moved_bad++;
    }
    CHECK(sticks == 995 && latest.frame_count == 995, "995 stick frames reach consumers");
    CHECK(latest.other_frames == 5, "5 other0 records counted, none delivered");
    CHECK(moved_bad == 0, "channel state never left centre while other0 arrived");
}


static void test_wheel_is_range_checked(void) {
    uint8_t buf[64];
    rc3_state_t st, sentinel;
    memset(&st, 0, sizeof(st));
    st.wheel = 777; st.roll = 1111;
    sentinel = st;

    const uint16_t bad[] = { 0, 300, 343, 1705, 2000, 2047 };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        build_frame(buf, 0x20, 0x02, 1024, 1024, 364, 1024, bad[i], 0x0c, 0x08, false);
        CHECK(rc3_decode_nrf_record(buf, sizeof(buf), 1, &st) == RC3_REC_UNKNOWN, "out-of-range wheel is not a stick record");
        CHECK(!rc3_decode_nrf_frame(buf, sizeof(buf), 1, &st), "out-of-range wheel is not reported as channels");
    }
    CHECK(memcmp(&st, &sentinel, sizeof(st)) == 0, "out-of-range wheel leaves the output untouched");

    const uint16_t good[] = { 344, 364, 1024, 1684, 1704 };
    for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
        build_frame(buf, 0x20, 0x02, 1024, 1024, 364, 1024, good[i], 0x0c, 0x08, false);
        CHECK(rc3_decode_nrf_record(buf, sizeof(buf), 2, &st) == RC3_REC_STICK && st.wheel == good[i], "in-range wheel decodes as a stick");
    }

    /* A held state survives an out-of-range wheel frame */
    rc3_state_t latest, dec;
    memset(&latest, 0, sizeof(latest));
    memset(&dec, 0, sizeof(dec));
    build_frame(buf, 0x20, 0x02, 900, 1100, 500, 1000, 1300, 0x0c, 0x08, false);
    rc3_rec_t r1 = rc3_decode_nrf_record(buf, sizeof(buf), 10, &dec);
    rc3_state_apply(&latest, r1, &dec);
    build_frame(buf, 0x20, 0x02, 900, 1100, 500, 1000, 0, 0x0c, 0x08, false);
    memset(&dec, 0, sizeof(dec));
    rc3_rec_t r2 = rc3_decode_nrf_record(buf, sizeof(buf), 20, &dec);
    rc3_state_apply(&latest, r2, &dec);
    CHECK(latest.frame_count == 1 && latest.wheel == 1300 && latest.unknown_frames == 1, "wheel glitch frame is held out, last good wheel kept");
}

static void test_normalization_and_clamping(void) {
    CHECK(fabsf(rc3_norm_signed(1024) -  0.0f) < 1e-5f, "norm_signed center == 0");
    CHECK(fabsf(rc3_norm_signed(1684) -  1.0f) < 1e-5f, "norm_signed max == +1");
    CHECK(fabsf(rc3_norm_signed(364)  - -1.0f) < 1e-5f, "norm_signed min == -1");
    CHECK(fabsf(rc3_norm_signed(0)    - -1.0f) < 1e-5f, "norm_signed clamps low");
    CHECK(fabsf(rc3_norm_signed(2047) -  1.0f) < 1e-5f, "norm_signed clamps high");

    CHECK(fabsf(rc3_norm_unit(364)    -  0.0f) < 1e-5f, "norm_unit min == 0");
    CHECK(fabsf(rc3_norm_unit(1684)   -  1.0f) < 1e-5f, "norm_unit max == 1");
    CHECK(fabsf(rc3_norm_unit(0)      -  0.0f) < 1e-5f, "norm_unit clamps low");
    CHECK(fabsf(rc3_norm_unit(2047)   -  1.0f) < 1e-5f, "norm_unit clamps high");
}

static void test_lifecycle_host(void) {
    rc3_state_t st;
    CHECK(!rc3_poll(NULL, &st), "rc3_poll(NULL, &st) returns false");
    rc3_stop(NULL); /* must not crash */

    rc3_config_t cfg = {
        .proc_name = "__nonexistent_proc__",
        .nrf_dev_path = "/dev/null",
        .prune_after_s = 0.1,
        .auto_retry = false
    };
    rc3_handle_t *h = rc3_start(&cfg);
    CHECK(h != NULL, "rc3_start returns valid handle");
    CHECK(!rc3_poll(h, NULL), "rc3_poll(h, NULL) returns false");
    CHECK(!rc3_poll(h, &st), "rc3_poll returns false before any frame");
    rc3_stop(h);
}

int main(void) {
    test_decode_edge_cases();
    test_decode_and_crosstalk();
    test_other0_never_becomes_channels();
    test_state_apply_hides_other_records();
    test_one_hertz_stream();
    test_wheel_is_range_checked();
    test_normalization_and_clamping();
    test_lifecycle_host();

    printf("rc3_input tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
