#define _GNU_SOURCE
#include "../rc3_proto_map.h"

#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, msg) do { \
    if (cond) g_pass++; \
    else { fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); g_fail++; } \
} while (0)

int main(void) {
    rc3_state_t st;
    rc_frame_out_t o;
    memset(&st, 0, sizeof(st));
    st.frame_count = 77; st.roll = 1684; st.pitch = 364; st.throttle = 1024;
    st.yaw = 1354; st.wheel = 694; st.sw2 = 0xFF; st.sw1 = 0x15;
    rc3_to_frame_out(&st, &o);

    CHECK(sizeof(o) == 40, "rc_frame_out_t is 40 bytes");
    CHECK(o.seq == 77, "seq from frame_count");
    CHECK(o.roll == 1684 && o.pitch == 364 && o.throttle == 1024 &&
          o.yaw == 1354 && o.wheel == 694, "channels mapped");
    CHECK(o.r_3pos_raw == 0x0C, "r_3pos_raw = sw2 & 0x0c");
    CHECK(o.r_shoulder == 1, "r_shoulder = sw1 bit0");
    CHECK(o.l_3pos == 1, "l_3pos = (sw1 & 0x0c) >> 2");
    CHECK(o.l_shoulder == 1, "l_shoulder = sw1 bit4 normalized to 1");
    CHECK(o.chk_ok == 1, "chk_ok set");
    CHECK(o.reserved[0] == 0 && o.reserved[5] == 0, "reserved zeroed");

    st.sw1 = 0x0C; st.sw2 = 0x00;
    rc3_to_frame_out(&st, &o);
    CHECK(o.l_3pos == 3 && o.r_shoulder == 0 && o.l_shoulder == 0 && o.r_3pos_raw == 0,
          "alternate switch decode");

    char line[512];
    st.sw1 = 0x15; st.sw2 = 0x08;
    rc3_to_frame_out(&st, &o);
    int n = rc3_frame_out_to_json(&o, line, sizeof(line));
    const char *want = "{\"seq\":77,\"chk_ok\":1,\"roll\":1684,\"pitch\":364,\"throttle\":1024,"
                       "\"yaw\":1354,\"wheel\":694,\"r_3pos_raw\":8,\"r_shoulder\":1,"
                       "\"l_3pos\":1,\"l_shoulder\":1}\n";
    CHECK(n == (int)strlen(want) && strcmp(line, want) == 0, "JSON matches gfsk_rc_decode format");
    CHECK(rc3_frame_out_to_json(&o, line, 8) > 8, "truncation reported by snprintf");

    printf("rc3_proto_map tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
