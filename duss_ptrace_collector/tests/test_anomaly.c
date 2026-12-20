#define _GNU_SOURCE
#include "../anomaly.h"
#include "../duss_tap.h"

#include <stdio.h>
#include <stdlib.h>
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
        if (b < len) {
            if ((val >> i) & 1u) buf[b] |= (uint8_t)(1u << (bp % 8));
            else buf[b] &= (uint8_t)~(1u << (bp % 8));
        }
    }
}

static void build_nrf(uint8_t out[NRF_COPY_LEN], size_t off, uint8_t f4, uint8_t f16,
                      uint16_t r, uint16_t p, uint16_t t, uint16_t y, uint16_t w, bool bad_chk) {
    memset(out, 0, NRF_COPY_LEN);
    uint8_t *f = out + off;
    f[0] = NRF_FRAME_SOF; f[1] = NRF_FRAME_LEN; f[2] = 0x00; f[4] = f4;
    pack_u11_lsb(f + 4, 16, NRF_BIT_ROLL, r);
    pack_u11_lsb(f + 4, 16, NRF_BIT_PITCH, p);
    pack_u11_lsb(f + 4, 16, NRF_BIT_THROTTLE, t);
    pack_u11_lsb(f + 4, 16, NRF_BIT_YAW, y);
    pack_u11_lsb(f + 4, 16, NRF_BIT_WHEEL, w);
    f[16] = f16; f[17] = 0x00; f[18] = 0x0c; f[19] = 0x00;
    uint8_t s = 0;
    for (int i = 5; i < NRF_FRAME_LEN; i++) s = (uint8_t)(s + f[i]);
    f[3] = bad_chk ? (uint8_t)(s ^ 0x55) : s;
}

static void build_duss(uint8_t out[DUSS_UPLINK_LEN], uint16_t r, uint16_t p, uint16_t w) {
    memset(out, 0, DUSS_UPLINK_LEN);
    out[0] = DUSS_MAGIC_0; out[1] = DUSS_MAGIC_1; out[2] = DUSS_MAGIC_2; out[3] = DUSS_MAGIC_3;
    out[7] = DUSS_CLASS_RC; out[8] = DUSS_SENDER_LO; out[9] = DUSS_SENDER_HI;
    pack_u11_lsb(out, DUSS_UPLINK_LEN, BIT_ROLL, r);
    pack_u11_lsb(out, DUSS_UPLINK_LEN, BIT_PITCH, p);
    pack_u11_lsb(out, DUSS_UPLINK_LEN, BIT_WHEEL, w);
}

typedef struct { anomaly_t a; stats_t st; out_ring_t ring; uint64_t t; FILE *log; } rig_t;

static void rig_init(rig_t *g) {
    memset(g, 0, sizeof(*g));
    g->log = tmpfile();
    anomaly_init(&g->a, g->log);
    stats_init(&g->st);
    g->st.anom = &g->a;
    g->t = 1000000000ULL;
}

static void feed(rig_t *g, size_t off, uint8_t f16, uint16_t r, uint16_t p, uint16_t w, bool bad) {
    uint8_t buf[NRF_COPY_LEN];
    build_nrf(buf, off, 0x00, f16, r, p, 364, 1024, w, bad);
    g->t += 5000000ULL;
    anomaly_note_read(&g->a, 1031);
    parse_nrf_read_buffer(buf, sizeof(buf), true, &g->st, &g->ring, g->t);
}

static void feed_clean(rig_t *g, int n) {
    for (int i = 0; i < n; i++) feed(g, 0, 0x0c, (uint16_t)(1024 + i % 5), (uint16_t)(1024 + i % 3), 694, false);
}

static char *log_text(rig_t *g) {
    static char text[65536];
    fflush(g->log);
    rewind(g->log);
    size_t n = fread(text, 1, sizeof(text) - 1, g->log);
    text[n] = 0;
    return text;
}

static void test_transient_spike(void) {
    rig_t g; rig_init(&g);
    feed_clean(&g, 300);
    feed(&g, 0, 0x0c, 364, 1684, 300, false);
    feed_clean(&g, 5);
    CHECK(g.a.events == 1 && g.a.ev_transient == 1, "one transient spike detected and classified");
    CHECK(g.a.ev_step == 0 && g.a.ev_other == 0, "not classified as step/other");
    char *t = log_text(&g);
    CHECK(strstr(t, "TRANSIENT") != NULL, "log names TRANSIENT");
    CHECK(strstr(t, "MISMATCH") == NULL && strstr(t, "calc(5..19)") != NULL, "checksum line printed and OK");
    CHECK(strstr(t, "held :") != NULL && strstr(t, "R=364(") != NULL, "held and new values printed");
    CHECK(g.a.frames_normal >= 300, "normal frames counted");
}

static void test_persistent_step(void) {
    rig_t g; rig_init(&g);
    feed_clean(&g, 300);
    for (int i = 0; i < 6; i++) feed(&g, 0, 0x0c, 364, 1684, 300, false);
    CHECK(g.a.events == 1 && g.a.ev_step == 1, "persistent change classified as STEP");
}

static void test_other_and_flush(void) {
    rig_t g; rig_init(&g);
    feed_clean(&g, 300);
    feed(&g, 0, 0x0c, 364, 1684, 300, false);
    feed(&g, 0, 0x0c, 1500, 500, 1500, false);
    feed(&g, 0, 0x0c, 600, 1300, 900, false);
    feed(&g, 0, 0x0c, 1700, 400, 400, false);
    CHECK(g.a.events == 1 && g.a.ev_other == 1, "unstable values classified OTHER");

    rig_t h; rig_init(&h);
    feed_clean(&h, 300);
    feed(&h, 0, 0x0c, 364, 1684, 300, false);
    CHECK(h.a.pending, "event pending after one frame");
    anomaly_flush(&h.a);
    CHECK(h.a.ev_unresolved == 1 && !h.a.pending, "flush resolves pending event as UNRESOLVED");
}

static void test_axis_count_and_threshold(void) {
    rig_t g; rig_init(&g);
    feed_clean(&g, 300);
    feed(&g, 0, 0x0c, 364, 1684, 694, false);
    feed_clean(&g, 5);
    CHECK(g.a.events == 0, "two-axis jump ignored with min_axes=3");

    rig_t h; rig_init(&h);
    anomaly_configure(&h.a, 0, 2, 0);
    feed_clean(&h, 300);
    feed(&h, 0, 0x0c, 364, 1684, 694, false);
    feed_clean(&h, 5);
    CHECK(h.a.events == 1, "two-axis jump detected with min_axes=2");

    rig_t k; rig_init(&k);
    feed_clean(&k, 300);
    feed(&k, 0, 0x0c, 1024 + 200 - 4, 1024 + 199, 694 + 199, false);
    feed_clean(&k, 5);
    CHECK(k.a.events == 0, "jump just under threshold ignored");
    rig_t m; rig_init(&m);
    feed_clean(&m, 300);
    feed(&m, 0, 0x0c, 1024 + 204, 1024 + 202, 694 + 200, false);
    feed_clean(&m, 5);
    CHECK(m.a.events == 1, "jump at threshold detected");
}

static void test_slow_ramp_not_flagged(void) {
    rig_t g; rig_init(&g);
    feed_clean(&g, 300);
    for (int i = 0; i < 100; i++) feed(&g, 0, 0x0c, (uint16_t)(1024 + i * 10), (uint16_t)(1024 + i * 5), (uint16_t)(694 + i * 8), false);
    CHECK(g.a.events == 0, "smooth fast stick sweep is not an anomaly");
}

static void test_invariant_byte(void) {
    rig_t g; rig_init(&g);
    feed_clean(&g, 300);
    feed(&g, 0, 0x5a, 364, 1684, 300, false);
    feed_clean(&g, 5);
    CHECK(g.a.events == 1, "spike with changed constant byte detected");
    CHECK(g.a.ev_flag[ANOM_R_INVARIANT] == 1, "invariant rule flags the event");
    CHECK(g.a.normal_flag[ANOM_R_INVARIANT] == 0, "invariant rule has no false positives on clean frames");
    CHECK((g.a.ev.inv_bytes >> 16) & 1u, "byte 16 recorded as violated");
    CHECK(strstr(log_text(&g), "invariant bytes changed: [16]=0x5a") != NULL, "log names the changed byte");
}

static void test_prior_reject_and_context(void) {
    rig_t g; rig_init(&g);
    feed_clean(&g, 300);
    feed(&g, 0, 0x0c, 364, 1684, 300, true);
    feed(&g, 0, 0x0c, 364, 1684, 300, false);
    feed_clean(&g, 5);
    CHECK(g.a.rej_bad_chk == 1 && g.a.rej_total == 1, "bad checksum read recorded");
    CHECK(g.a.events == 1 && g.a.ev_flag[ANOM_R_PRIOR_REJECT] == 1, "event flagged as preceded by a rejected read");
    char *t = log_text(&g);
    CHECK(strstr(t, "bad-checksum") != NULL && strstr(t, "chk stored=") != NULL, "rejected read printed with checksum values");

    uint8_t junk[NRF_COPY_LEN];
    memset(junk, 0x11, sizeof(junk));
    rig_t h; rig_init(&h);
    feed_clean(&h, 20);
    anomaly_note_read(&h.a, 64);
    parse_nrf_read_buffer(junk, sizeof(junk), true, &h.st, &h.ring, h.t + 1000);
    CHECK(h.a.rej_no_sof == 1 && h.st.non_rc_datagrams == 1, "no-SOF read recorded and still counted in stats");
}

static void test_offset_and_readlen_flags(void) {
    rig_t g; rig_init(&g);
    feed_clean(&g, 300);
    feed(&g, NRF_SLOT_OFFSET, 0x0c, 364, 1684, 300, false);
    feed_clean(&g, 5);
    CHECK(g.a.events == 1 && g.a.ev_flag[ANOM_R_OFFSET] == 1, "frame at unusual offset flagged");

    rig_t h; rig_init(&h);
    feed_clean(&h, 300);
    uint8_t buf[NRF_COPY_LEN];
    build_nrf(buf, 0, 0, 0x0c, 364, 1684, 364, 1024, 300, false);
    h.t += 5000000ULL;
    anomaly_note_read(&h.a, 512);
    parse_nrf_read_buffer(buf, sizeof(buf), true, &h.st, &h.ring, h.t);
    feed_clean(&h, 5);
    CHECK(h.a.events == 1 && h.a.ev_flag[ANOM_R_RETLEN] == 1, "unusual read() length flagged");
}

static void test_multi_sof_and_dt(void) {
    rig_t g; rig_init(&g);
    feed_clean(&g, 300);
    uint8_t buf[NRF_COPY_LEN];
    build_nrf(buf, 0, 0, 0x0c, 364, 1684, 364, 1024, 300, false);
    buf[40] = NRF_FRAME_SOF; buf[41] = NRF_FRAME_LEN;
    g.t += 5000000ULL;
    anomaly_note_read(&g.a, 1031);
    parse_nrf_read_buffer(buf, sizeof(buf), true, &g.st, &g.ring, g.t);
    feed_clean(&g, 5);
    CHECK(g.a.events == 1 && g.a.ev_flag[ANOM_R_MULTI_SOF] == 1, "second SOF candidate flagged");

    rig_t h; rig_init(&h);
    feed_clean(&h, 300);
    h.t += 40000000ULL;
    feed(&h, 0, 0x0c, 364, 1684, 300, false);
    feed_clean(&h, 5);
    CHECK(h.a.events == 1 && h.a.ev_flag[ANOM_R_DT] == 1, "late arrival flagged by dt rule");
}

static void test_duss_path_and_safety(void) {
    anomaly_t a;
    stats_t st;
    out_ring_t ring;
    memset(&ring, 0, sizeof(ring));
    anomaly_init(&a, tmpfile());
    stats_init(&st);
    st.anom = &a;

    uint8_t pkt[DUSS_UPLINK_LEN];
    uint64_t t = 1000000000ULL;
    for (int i = 0; i < 40; i++) {
        build_duss(pkt, 1024, 1024, 694);
        t += 50000000ULL;
        parse_duss_rc_datagram(pkt, sizeof(pkt), true, &st, &ring, t);
    }
    build_duss(pkt, 364, 1684, 300);
    t += 50000000ULL;
    parse_duss_rc_datagram(pkt, sizeof(pkt), true, &st, &ring, t);
    for (int i = 0; i < 4; i++) {
        build_duss(pkt, 1024, 1024, 694);
        t += 50000000ULL;
        parse_duss_rc_datagram(pkt, sizeof(pkt), true, &st, &ring, t);
    }
    CHECK(a.events == 1 && a.ev_transient == 1, "DUSS path detects and classifies a spike");

    anomaly_on_nrf_frame(NULL, pkt, sizeof(pkt), 0, 0);
    anomaly_on_duss_frame(NULL, pkt, sizeof(pkt), 0);
    anomaly_on_reject(NULL, pkt, sizeof(pkt), ANOM_NO_OFF, "x", 0);
    anomaly_note_read(NULL, 1);
    anomaly_flush(NULL);
    anomaly_print_summary(NULL);
    CHECK(1, "NULL detector is safe");

    rig_t g; rig_init(&g);
    g.a.enabled = false;
    feed_clean(&g, 300);
    feed(&g, 0, 0x0c, 364, 1684, 300, false);
    CHECK(g.a.events == 0 && g.a.frames_total == 0, "disabled detector does nothing");
    CHECK(g.st.count == 301, "decoding statistics unaffected by a disabled detector");
}

static void test_summary_output(void) {
    rig_t g; rig_init(&g);
    feed_clean(&g, 300);
    feed(&g, 0, 0x5a, 364, 1684, 300, true);
    feed(&g, 0, 0x5a, 364, 1684, 300, false);
    feed_clean(&g, 5);
    anomaly_print_summary(&g.a);
    char *t = log_text(&g);
    CHECK(strstr(t, "[anomaly-summary] frames=") != NULL, "summary printed");
    CHECK(strstr(t, "invariant-byte-changed") != NULL && strstr(t, "prior-rejected-read") != NULL, "rule table printed");
}

int main(void) {
    test_transient_spike();
    test_persistent_step();
    test_other_and_flush();
    test_axis_count_and_threshold();
    test_slow_ramp_not_flagged();
    test_invariant_byte();
    test_prior_reject_and_context();
    test_offset_and_readlen_flags();
    test_multi_sof_and_dt();
    test_duss_path_and_safety();
    test_summary_output();
    printf("anomaly tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
