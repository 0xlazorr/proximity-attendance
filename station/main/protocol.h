#ifndef ATT1_PROTOCOL_H
#define ATT1_PROTOCOL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ATT1_PROTO_VERSION      0x01u
#define ATT1_MSG_CHECKIN        0x01u
#define ATT1_MSG_CHALLENGE      0x02u
#define ATT1_MSG_RECEIPT        0x03u
#define ATT1_MSG_HOST_CERT      0x04u

#define ATT1_MAX_SIG_LEN        72u
#define ATT1_NONCE_LEN          16u
#define ATT1_TAG_LEN            8u
#define ATT1_PUBKEY_LEN         65u
#define ATT1_NONCE_TTL_SEC      20u
#define ATT1_MAX_SLOTS          8u
#define ATT1_MAX_ROSTER         512u
#define ATT1_MAX_CHECKIN_WIRE   109u

typedef enum {
    ATT1_RES_OK            = 0,
    ATT1_RES_OK_DUPLICATE  = 1,
    ATT1_RES_UNKNOWN       = 2,
    ATT1_RES_EXPIRED       = 3,
    ATT1_RES_BAD_SIG       = 4,
    ATT1_RES_WINDOW_CLOSED = 5,
    ATT1_RES_BUSY_RETRY    = 6
} att1_result_t;

typedef enum {
    ATT1_FLAG_NONE               = 0x0000u,
    ATT1_FLAG_COUNTER_REGRESSION = 0x0001u,
    ATT1_FLAG_LOW_RSSI           = 0x0002u,
    ATT1_FLAG_UNKNOWN_TAG        = 0x0004u,
    ATT1_FLAG_TIMING_ANOMALY     = 0x0008u,
    ATT1_FLAG_STATION_RSSI       = 0x0010u
} att1_flag_t;

typedef enum {
    ATT1_SESSION_CONFIGURED    = 0,
    ATT1_SESSION_WINDOW_OPEN   = 1,
    ATT1_SESSION_WINDOW_CLOSED = 2,
    ATT1_SESSION_FINALIZED     = 3
} att1_session_state_t;

typedef struct {
    uint8_t  version;
    uint32_t host_id;
    uint32_t course_id;
    uint32_t valid_from;
    uint32_t valid_to;
    uint8_t  host_pubkey[ATT1_PUBKEY_LEN];
    uint8_t  sig_len;
    uint8_t  sig[ATT1_MAX_SIG_LEN];
} att1_host_cert_t;

typedef struct {
    uint8_t  version;
    uint32_t session_id;
    uint8_t  host_nonce[ATT1_NONCE_LEN];
    uint32_t host_time;
    uint8_t  ping_index;
    uint8_t  sig_len;
    uint8_t  sig[ATT1_MAX_SIG_LEN];
} att1_challenge_t;

typedef struct {
    uint8_t  version;
    uint32_t session_id;
    uint8_t  nonce[ATT1_NONCE_LEN];
    uint8_t  tag[ATT1_TAG_LEN];
    uint32_t counter;
    int8_t   rssi;
    uint8_t  ping;
    uint8_t  sig_len;
    uint8_t  sig[ATT1_MAX_SIG_LEN];
} att1_checkin_t;

typedef struct {
    uint8_t  result;
    uint32_t session_id;
    uint8_t  tag[ATT1_TAG_LEN];
    uint8_t  ping;
    uint32_t host_time;
    uint8_t  sig_len;
    uint8_t  sig[ATT1_MAX_SIG_LEN];
} att1_receipt_t;

typedef struct {
    uint8_t  tag[ATT1_TAG_LEN];
    uint8_t  pubkey[ATT1_PUBKEY_LEN];
    uint32_t last_counter;
    bool     has_seen_counter;
} att1_roster_entry_t;

typedef struct {
    bool     in_use;
    uint16_t conn_handle;
    uint8_t  nonce[ATT1_NONCE_LEN];
    uint32_t issued_at;
    uint8_t  ping_index;
} att1_nonce_slot_t;

typedef bool (*att1_verify_p256_fn)(
    const uint8_t pubkey[ATT1_PUBKEY_LEN],
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t *der_sig,
    size_t sig_len,
    void *user_ctx
);

/* Safe big-endian explicit byte readers and writers (zero struct casts) */
static inline uint16_t att1_rd_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint32_t att1_rd_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static inline void att1_wr_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

static inline void att1_wr_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

bool att1_parse_host_cert(const uint8_t *buf, size_t len, att1_host_cert_t *out);
bool att1_parse_challenge(const uint8_t *buf, size_t len, att1_challenge_t *out);
bool att1_parse_checkin(const uint8_t *buf, size_t len, att1_checkin_t *out);
bool att1_parse_receipt(const uint8_t *buf, size_t len, att1_receipt_t *out);

void att1_compute_student_tag(
    const uint8_t pubkey[ATT1_PUBKEY_LEN],
    uint32_t session_id,
    uint8_t out_tag[ATT1_TAG_LEN]
);

void att1_compute_log_hash(
    const uint8_t prev_hash[32],
    uint32_t seq,
    uint32_t host_time,
    uint16_t flags,
    int8_t effective_rssi,
    const uint8_t *raw_checkin,
    uint16_t raw_len,
    uint8_t out_hash[32]
);

bool att1_session_can_transition(att1_session_state_t from, att1_session_state_t to);
bool att1_nonce_issue(
    att1_nonce_slot_t slots[ATT1_MAX_SLOTS],
    size_t max_slots,
    uint16_t conn_handle,
    const uint8_t nonce[ATT1_NONCE_LEN],
    uint32_t now_sec,
    uint8_t ping_index
);
bool att1_nonce_consume(
    att1_nonce_slot_t slots[ATT1_MAX_SLOTS],
    size_t max_slots,
    uint16_t conn_handle,
    const uint8_t nonce[ATT1_NONCE_LEN],
    uint32_t now_sec,
    uint8_t expected_ping,
    uint32_t *out_age_sec
);
void att1_nonce_evict_idle(
    att1_nonce_slot_t slots[ATT1_MAX_SLOTS],
    size_t max_slots,
    uint32_t now_sec,
    uint32_t idle_timeout_sec
);

#ifdef __cplusplus
}
#endif

#endif /* ATT1_PROTOCOL_H */
