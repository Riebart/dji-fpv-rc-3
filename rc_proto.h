#ifndef RC_PROTO_H
#define RC_PROTO_H

#include <stdint.h>

typedef struct {
    uint64_t seq;
    uint32_t roll;
    uint32_t pitch;
    uint32_t throttle;
    uint32_t yaw;
    uint32_t wheel;
    uint8_t  r_3pos_raw;
    uint8_t  r_shoulder;
    uint8_t  l_3pos;
    uint8_t  l_shoulder;
    uint8_t  chk_ok;
    uint8_t  reserved[6];
} rc_frame_out_t;

_Static_assert(sizeof(rc_frame_out_t) == 40, "rc_frame_out_t ABI size mismatch");
#endif
