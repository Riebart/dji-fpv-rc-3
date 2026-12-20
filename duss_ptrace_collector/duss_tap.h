#ifndef DUSS_TAP_H
#define DUSS_TAP_H

#define _GNU_SOURCE
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <time.h>

#define MAX_PAYLOAD_COPY 4096
#define MAX_IOV_COUNT    64
#define MAX_TIDS         512
#define RING_CAP         8192
#define OUT_RING_CAP     1024
#define RAW_RING_CAP     256

/* 37-byte DUSS RC uplink datagram (dji_gfsk_agent -> dji_sys mailbox 0x1c01) */
#define DUSS_UPLINK_LEN  37
#define DUSS_MAGIC_0     0x21
#define DUSS_MAGIC_1     0x12
#define DUSS_MAGIC_2     0xad
#define DUSS_MAGIC_3     0xde
#define DUSS_CLASS_RC    0x1c
#define DUSS_SENDER_LO   0x03
#define DUSS_SENDER_HI   0x0e

/* 11-bit LSB-first stick & wheel bit offsets in the 37-byte DUSS packet */
#define BIT_ROLL         200
#define BIT_PITCH        211
#define BIT_THROTTLE     222
#define BIT_YAW          233
#define BIT_WHEEL        244

/* 20-byte 0x96 0x14 GFSK frame from /dev/slave_nrf52810_rx (at offset +0x20) */
#define NRF_FRAME_SOF    0x96
#define NRF_FRAME_LEN    0x14
#define NRF_SLOT_OFFSET  0x20
#define NRF_COPY_LEN     64

/* 11-bit LSB-first bit offsets inside 16-byte payload (frame[4..19]) */
#define NRF_BIT_ROLL     32
#define NRF_BIT_PITCH    43
#define NRF_BIT_THROTTLE 54
#define NRF_BIT_YAW      65
#define NRF_BIT_WHEEL    76

/*
 * A second, non-stick record type shares the 0x96 0x14 envelope and a VALID checksum.
 * It arrives about once per second in place of one stick sample ("other0"); decoded as
 * sticks it reads roll~145, throttle/yaw/wheel 0 and a pitch that follows byte 10, which
 * is what produced the random weapon switch / backwards-left movement.  Signature bytes
 * (all four must match) come from a raw-dump analysis; byte 10 is its only varying byte.
 */
#define NRF_OTHER0_B4    0x02
#define NRF_OTHER0_B7    0x01
#define NRF_OTHER0_B16   0x1c
#define NRF_OTHER0_B17   0xee

/* All five channels (roll, pitch, throttle, yaw, wheel) observed 364..1684 in a 120 s capture; +/-20 margin */
#define NRF_STICK_MIN    344
#define NRF_STICK_MAX    1704
/* f[4] is not part of the checksum; it took values 0..5 on stick frames (meaning unknown) */
#define NRF_STICK_B4_MAX 5

typedef enum {
    MODE_DUSS_SEND = 0,
    MODE_NRF_READ  = 1
} tap_mode_t;

static inline uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

typedef enum {
    REC_STICK   = 0,  /* channel values */
    REC_OTHER   = 1,  /* known non-stick record ("other0") */
    REC_UNKNOWN = 2   /* checksum-valid frame that is neither */
} rec_kind_t;

typedef struct {
    uint64_t t_ns;
    uint8_t  seq;
    uint16_t roll;
    uint16_t pitch;
    uint16_t throttle;
    uint16_t yaw;
    uint16_t wheel;
    uint8_t  sw1;
    uint8_t  sw2;
    uint8_t  seq_gap;
    uint8_t  rec;                 /* rec_kind_t */
    uint8_t  other_kind;          /* which known non-stick record (0 = other0) */
    uint8_t  raw[NRF_FRAME_LEN];  /* raw 20-byte frame for REC_OTHER / REC_UNKNOWN */
} decoded_frame_t;

typedef struct {
    decoded_frame_t buf[OUT_RING_CAP];
    size_t          head;
    size_t          tail;
    uint64_t        dropped;
    bool            done;
    pthread_mutex_t mtx;
    pthread_cond_t  cv;
    pthread_t       thread;
    bool            started;
} out_ring_t;

typedef struct {
    uint64_t t_ns;
    uint32_t ret_len;
    uint32_t copy_len;
    uint8_t  data[MAX_PAYLOAD_COPY];
} raw_record_t;

typedef struct {
    raw_record_t    *buf;
    size_t           cap;
    size_t           head;
    size_t           tail;
    uint64_t         dropped;
    bool             done;
    pthread_mutex_t  mtx;
    pthread_cond_t   cv;
    pthread_t        thread;
    bool             started;
} raw_ring_t;

typedef enum {
    CAP_NONE = 0,
    CAP_CONTIG,
    CAP_IOV
} cap_kind_t;

typedef struct {
    pid_t      tid;
    bool       attached;
    bool       in_syscall;
    bool       saw_target_fd;
    uint64_t   nr;
    int        fd;
    cap_kind_t cap_kind;
    uintptr_t  buf_ptr;
    size_t     len;
    uintptr_t  iov_ptr;
    size_t     iov_cnt;
    uint64_t   t_entry_ns;
} tid_state_t;

typedef struct {
    tid_state_t entries[MAX_TIDS];
    size_t      count;
} tid_table_t;

struct anomaly; /* anomaly.h */

typedef struct {
    uint64_t count;
    uint64_t interval_count;
    uint64_t interval_start_ns;
    uint64_t dt_samples;
    uint64_t syscall_events;
    uint64_t failed_syscalls;
    uint64_t non_rc_datagrams;
    uint64_t start_ns;
    uint64_t last_msg_ns;
    uint64_t sum_dt_ns;
    uint64_t min_dt_ns;
    uint64_t max_dt_ns;
    double   m2_dt_ns;
    double   mean_dt_ns;
    uint64_t dt_ring[RING_CAP];
    size_t   dt_ring_len;
    size_t   dt_ring_idx;

    bool     have_seq;
    uint8_t  last_seq;
    uint64_t seq_gaps;
    uint64_t missed_frames;

    uint64_t copy_samples;
    uint64_t sum_copy_ns;
    uint64_t max_copy_ns;

    uint64_t stop_samples;
    uint64_t sum_stop_ns;
    uint64_t max_stop_ns;

    uint64_t other_records;   /* known non-stick records (other0) */
    uint64_t unknown_records; /* checksum-valid frames that are neither stick nor other0 */
    uint64_t stick_variants;  /* stick frames whose signature bytes differ from the known stick signature */

    struct anomaly *anom; /* optional spurious-frame watcher (NULL = off) */
} stats_t;

/* proc_lookup.c */
pid_t find_pid_by_name(const char *target_name);
bool  find_unix_inode_for_name(const char *abstract_name, char *out_ino, size_t out_sz);
int   find_fd_for_inode(pid_t pid, const char *inode);
int   find_fd_for_path(pid_t pid, const char *target_path);

/* out_ring.c */
bool     out_ring_init(out_ring_t *r);
bool     out_ring_try_push(out_ring_t *r, const decoded_frame_t *f);
uint64_t out_ring_dropped(out_ring_t *r);
void     out_ring_shutdown(out_ring_t *r);

bool     raw_ring_init(raw_ring_t *r, size_t cap);
bool     raw_ring_try_push(raw_ring_t *r, uint64_t t_ns, uint32_t ret_len,
                           const uint8_t *data, uint32_t copy_len);
uint64_t raw_ring_dropped(raw_ring_t *r);
void     raw_ring_shutdown(raw_ring_t *r);

/* stats.c */
void    stats_init(stats_t *s);
void    stats_record_copy(stats_t *s, uint64_t dt_ns);
void    stats_record_stop(stats_t *s, uint64_t dt_ns);
uint8_t stats_record_msg(stats_t *s, uint64_t t_ns, uint8_t seq, bool track_seq);
void    stats_print(stats_t *s, uint64_t dropped_out, double expected_hz, bool reset_interval);

/* duss_decode.c */
void parse_duss_rc_datagram(const uint8_t *buf, size_t len,
                            bool quiet, stats_t *stats,
                            out_ring_t *out_ring, uint64_t t_ns);
void parse_nrf_read_buffer(const uint8_t *buf, size_t len,
                           bool quiet, stats_t *stats,
                           out_ring_t *out_ring, uint64_t t_ns);

rec_kind_t nrf_classify_frame(const uint8_t *frame, uint16_t ch[5]);
bool       nrf_stick_signature_ok(const uint8_t *frame);

/* out_ring.c: one JSON line (no newline) per record; returns the length written */
size_t format_frame_json(const decoded_frame_t *f, char *out, size_t cap);

/* ptrace_core.c */
tid_state_t *tid_table_get_or_add(tid_table_t *tbl, pid_t tid, bool *created);
ssize_t      read_tracee_mem(pid_t tid, uintptr_t remote_addr, void *dst, size_t len);
size_t       read_tracee_iov_payload(pid_t tid, uintptr_t iov_ptr, size_t iov_cnt,
                                     uint8_t *dst, size_t dst_cap);
bool         seize_tid(pid_t tid, tid_table_t *tbl);
void         seed_all_threads(pid_t pid, tid_table_t *tbl);
bool         detach_single_tid(tid_state_t *st);
void         prune_idle_threads(tid_table_t *tbl);
void         detach_all_threads(tid_table_t *tbl);
int          query_syscall_direction(pid_t tid);

#endif /* DUSS_TAP_H */
