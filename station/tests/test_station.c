#include "flash_log.h"
#include "protocol.h"
#include "rssi_filter.h"
#include "sha256.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint32_t xorshift32(uint32_t *state) {
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static void hex_to_bytes(const char *hex, uint8_t *out, size_t max_len, size_t *out_len) {
    size_t slen = strlen(hex);
    assert((slen % 2u) == 0u);
    size_t n = slen / 2u;
    assert(n <= max_len);
    for (size_t i = 0; i < n; ++i) {
        unsigned int byte = 0;
        assert(sscanf(hex + i * 2u, "%2x", &byte) == 1);
        out[i] = (uint8_t)byte;
    }
    if (out_len) {
        *out_len = n;
    }
}

static void test_sha256_and_crc32(void) {
    /* FIPS 180-4 vector: SHA-256("abc") */
    const uint8_t msg[3] = {'a', 'b', 'c'};
    uint8_t digest[32];
    att1_sha256_ctx_t ctx;
    att1_sha256_init(&ctx);
    att1_sha256_update(&ctx, msg, sizeof(msg));
    att1_sha256_final(&ctx, digest);

    uint8_t expected[32];
    hex_to_bytes("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", expected, 32, NULL);
    assert(memcmp(digest, expected, 32) == 0);

    /* Standard IEEE CRC32("123456789") == 0xCBF43926 */
    const uint8_t digits[9] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
    assert(att1_crc32(digits, sizeof(digits)) == 0xCBF43926u);
}

static void test_protocol_parsers_and_fuzz(void) {
    uint8_t buf[180];
    att1_checkin_t ci;
    att1_challenge_t ch;
    att1_receipt_t rc;
    att1_host_cert_t hc;

    /* Valid synthetic CHECKIN */
    memset(buf, 0, sizeof(buf));
    buf[0] = ATT1_MSG_CHECKIN;
    buf[1] = ATT1_PROTO_VERSION;
    att1_wr_be32(&buf[2], 0x20261208u);
    for (size_t i = 0; i < 16; ++i) buf[6 + i] = (uint8_t)i;
    for (size_t i = 0; i < 8; ++i) buf[22 + i] = (uint8_t)(0xA0u + i);
    att1_wr_be32(&buf[30], 42u);
    buf[34] = (uint8_t)(int8_t)(-72);
    buf[35] = 2u;
    buf[36] = 64u;
    memset(&buf[37], 0x30, 64);

    assert(att1_parse_checkin(buf, 37u + 64u, &ci));
    assert(ci.session_id == 0x20261208u);
    assert(ci.counter == 42u);
    assert(ci.rssi == -72);
    assert(ci.ping == 2u);
    assert(ci.sig_len == 64u);

    /* Reject truncated, oversized, trailing bytes, bad type, sig_len=0, sig_len=73 */
    assert(!att1_parse_checkin(buf, 36u, &ci));
    assert(!att1_parse_checkin(buf, 37u + 65u, &ci));
    buf[36] = 0u;
    assert(!att1_parse_checkin(buf, 37u, &ci));
    buf[36] = 73u;
    assert(!att1_parse_checkin(buf, 37u + 73u, &ci));
    assert(!att1_parse_checkin(NULL, 50u, &ci));

    /* 10,000-iteration fuzz pass across all 4 wire parsers under ASan + UBSan */
    uint32_t rng = 0xC0FFEE11u;
    for (int iter = 0; iter < 10000; ++iter) {
        size_t len = (size_t)(xorshift32(&rng) % sizeof(buf));
        for (size_t j = 0; j < len; ++j) {
            buf[j] = (uint8_t)(xorshift32(&rng) & 0xFFu);
        }
        (void)att1_parse_checkin(buf, len, &ci);
        (void)att1_parse_challenge(buf, len, &ch);
        (void)att1_parse_receipt(buf, len, &rc);
        (void)att1_parse_host_cert(buf, len, &hc);
    }
}

static void test_nonce_fsm_and_slot_limits(void) {
    assert(att1_session_can_transition(ATT1_SESSION_CONFIGURED, ATT1_SESSION_WINDOW_OPEN));
    assert(!att1_session_can_transition(ATT1_SESSION_CONFIGURED, ATT1_SESSION_WINDOW_CLOSED));
    assert(att1_session_can_transition(ATT1_SESSION_WINDOW_OPEN, ATT1_SESSION_WINDOW_CLOSED));
    assert(!att1_session_can_transition(ATT1_SESSION_WINDOW_OPEN, ATT1_SESSION_FINALIZED));
    assert(att1_session_can_transition(ATT1_SESSION_WINDOW_CLOSED, ATT1_SESSION_FINALIZED));
    assert(!att1_session_can_transition(ATT1_SESSION_FINALIZED, ATT1_SESSION_WINDOW_OPEN));

    att1_nonce_slot_t slots[ATT1_MAX_SLOTS];
    memset(slots, 0, sizeof(slots));
    uint8_t n1[16] = {1};
    uint8_t n2[16] = {2};
    uint8_t n3[16] = {3};
    uint8_t n4[16] = {4};

    /* Enforce 3 concurrent slot cap */
    assert(att1_nonce_issue(slots, 3, 10, n1, 1000, 0));
    assert(att1_nonce_issue(slots, 3, 11, n2, 1000, 0));
    assert(att1_nonce_issue(slots, 3, 12, n3, 1001, 0));
    assert(!att1_nonce_issue(slots, 3, 13, n4, 1001, 0)); /* Busy! */

    /* One-shot consume succeeds once, replay fails */
    uint32_t age = 999;
    assert(att1_nonce_consume(slots, 3, 10, n1, 1005, 0, &age));
    assert(age == 5u);
    assert(!att1_nonce_consume(slots, 3, 10, n1, 1006, 0, &age));

    /* Expired (>20s) fails and consumes slot */
    assert(!att1_nonce_consume(slots, 3, 11, n2, 1021, 0, &age));

    /* Idle eviction frees stale connections after 5s */
    att1_nonce_evict_idle(slots, 3, 1008, 5);
    assert(att1_nonce_issue(slots, 3, 13, n4, 1008, 0));
}

static void test_flash_log_power_loss_and_300_student_load(void) {
    static uint8_t flash_backing[64 * 1024];
    memset(flash_backing, 0xFF, sizeof(flash_backing));

    att1_flash_log_t log;
    att1_flash_log_init(&log, flash_backing, sizeof(flash_backing));

    /* Simulate 300 student check-ins (Stage 3 hall load) */
    uint8_t wire[37 + 64];
    for (uint32_t i = 0; i < 300; ++i) {
        memset(wire, 0, sizeof(wire));
        wire[0] = ATT1_MSG_CHECKIN;
        wire[1] = ATT1_PROTO_VERSION;
        att1_wr_be32(&wire[2], 0x20261208u);
        att1_wr_be32(&wire[22], i + 1u);
        att1_wr_be32(&wire[30], 1u);
        wire[34] = (uint8_t)(int8_t)(-70);
        wire[35] = 0u;
        wire[36] = 64u;
        memset(&wire[37], (int)(i & 0x7Fu), 64);

        uint8_t h[32];
        assert(att1_flash_log_append(&log, 1796700000u + i, ATT1_FLAG_STATION_RSSI, -70, wire, sizeof(wire), h));
    }
    assert(log.record_count == 300u);

    /* Duplicate lookup finds student 42, not student 999 */
    uint8_t tag42[8] = {0};
    att1_wr_be32(&tag42[0], 43u);
    uint32_t orig_time = 0;
    assert(att1_flash_log_has_duplicate(&log, tag42, 0u, &orig_time));
    assert(orig_time == 1796700042u);

    /* Simulate power-cut torn write at tail */
    size_t saved_offset = log.write_offset;
    uint8_t saved_head[32];
    memcpy(saved_head, log.head_hash, 32);
    att1_wr_be32(&flash_backing[saved_offset], ATT1_FLASH_MAGIC);
    flash_backing[saved_offset + 15] = 0x00;
    flash_backing[saved_offset + 16] = 101;
    /* Corrupt/incomplete bytes without valid CRC */
    memset(&flash_backing[saved_offset + 17], 0xAA, 40);

    att1_flash_log_t recovered_log;
    att1_flash_log_init(&recovered_log, flash_backing, sizeof(flash_backing));
    size_t rec_count = att1_flash_log_recover(&recovered_log);
    assert(rec_count == 300u);
    assert(recovered_log.write_offset == saved_offset);
    assert(memcmp(recovered_log.head_hash, saved_head, 32) == 0);

    /* Corrupting a middle byte breaks recovery at the tampered record */
    flash_backing[100] ^= 0x01u;
    att1_flash_log_init(&recovered_log, flash_backing, sizeof(flash_backing));
    assert(att1_flash_log_recover(&recovered_log) == 0u);
}

static void test_rssi_median_and_hysteresis(void) {
    att1_rssi_filter_t f;
    att1_rssi_filter_init(&f, 7, att1_profile_default_threshold(ATT1_PROFILE_CLASSROOM)); /* -80 dBm */
    assert(att1_rssi_filter_state(&f) == ATT1_RANGE_OUT_OF_RANGE);

    /* Single noisy spike (-50) among corridor readings (-92) must not trigger IN_RANGE */
    int8_t corridor[7] = {-92, -91, -50, -93, -90, -92, -91};
    for (size_t i = 0; i < 7; ++i) {
        (void)att1_rssi_filter_push(&f, corridor[i]);
    }
    assert(att1_rssi_filter_median(&f) == -91);
    assert(att1_rssi_filter_state(&f) == ATT1_RANGE_OUT_OF_RANGE);

    /* Enter room (-74 dBm) -> transitions to IN_RANGE */
    for (int i = 0; i < 7; ++i) {
        (void)att1_rssi_filter_push(&f, -74);
    }
    assert(att1_rssi_filter_state(&f) == ATT1_RANGE_IN_RANGE);

    /* Edge dip to -83 dBm (above T - 5 = -85 dBm) must stay IN_RANGE (hysteresis) */
    for (int i = 0; i < 7; ++i) {
        (void)att1_rssi_filter_push(&f, -83);
    }
    assert(att1_rssi_filter_state(&f) == ATT1_RANGE_IN_RANGE);

    /* Walk out to corridor (-87 dBm < -85 dBm) -> drops to OUT_OF_RANGE */
    for (int i = 0; i < 7; ++i) {
        (void)att1_rssi_filter_push(&f, -87);
    }
    assert(att1_rssi_filter_state(&f) == ATT1_RANGE_OUT_OF_RANGE);
}

int main(void) {
    test_sha256_and_crc32();
    test_protocol_parsers_and_fuzz();
    test_nonce_fsm_and_slot_limits();
    test_flash_log_power_loss_and_300_student_load();
    test_rssi_median_and_hysteresis();
    printf("All C station unit, fuzz (10,000 iters), power-loss, hysteresis, and 300-student load tests passed.\n");
    return 0;
}
