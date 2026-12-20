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

    /* Alternating 0 / 2047 cross-talk check */
    build_frame(buf, 0, 0x01, 0, 2047, 0, 2047, 0, 0, 0, false);
    CHECK(rc3_decode_nrf_frame(buf, sizeof(buf), 200ULL, &st), "alternating 0/2047 decoded");
    CHECK(st.roll == 0 && st.pitch == 2047 && st.throttle == 0 &&
          st.yaw == 2047 && st.wheel == 0, "zero bit-bleed 0/2047");

    build_frame(buf, 0, 0x01, 2047, 0, 2047, 0, 2047, 0, 0, false);
    CHECK(rc3_decode_nrf_frame(buf, sizeof(buf), 300ULL, &st), "inverse 2047/0 decoded");
    CHECK(st.roll == 2047 && st.pitch == 0 && st.throttle == 2047 &&
          st.yaw == 0 && st.wheel == 2047, "zero bit-bleed 2047/0");

    /* Bad checksum rejected */
    build_frame(buf, 0, 0x01, 1024, 1024, 364, 1024, 1024, 0, 0, true);
    CHECK(!rc3_decode_nrf_frame(buf, sizeof(buf), 999ULL, &st), "bad checksum rejected");

    /* Offset +0x20 fallback */
    build_frame(buf, 0x20, 0x00, 500, 600, 700, 800, 900, 0x04, 0x08, false);
    CHECK(rc3_decode_nrf_frame(buf, sizeof(buf), 555ULL, &st), "decode offset +0x20");
    CHECK(st.roll == 500 && st.wheel == 900, "offset +0x20 channels exact");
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
    test_normalization_and_clamping();
    test_lifecycle_host();

    printf("rc3_input tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
