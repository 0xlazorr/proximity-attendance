#include "protocol.h"
#include "sha256.h"
#include <string.h>

static bool ct_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

bool att1_parse_host_cert(const uint8_t *buf, size_t len, att1_host_cert_t *out) {
    if (!buf || !out || len < 84u || len > 180u) {
        return false;
    }
    if (buf[0] != ATT1_MSG_HOST_CERT || buf[1] != ATT1_PROTO_VERSION) {
        return false;
    }
    uint8_t sig_len = buf[83];
    if (sig_len == 0u || sig_len > ATT1_MAX_SIG_LEN || len != (size_t)(84u + sig_len)) {
        return false;
    }
    if (buf[18] != 0x04u) {
        return false;
    }
    out->version = buf[1];
    out->host_id = att1_rd_be32(&buf[2]);
    out->course_id = att1_rd_be32(&buf[6]);
    out->valid_from = att1_rd_be32(&buf[10]);
    out->valid_to = att1_rd_be32(&buf[14]);
    memcpy(out->host_pubkey, &buf[18], ATT1_PUBKEY_LEN);
    out->sig_len = sig_len;
    memset(out->sig, 0, sizeof(out->sig));
    memcpy(out->sig, &buf[84], sig_len);
    return out->valid_to >= out->valid_from;
}

bool att1_parse_challenge(const uint8_t *buf, size_t len, att1_challenge_t *out) {
    if (!buf || !out || len < 28u || len > 100u) {
        return false;
    }
    if (buf[0] != ATT1_MSG_CHALLENGE || buf[1] != ATT1_PROTO_VERSION) {
        return false;
    }
    uint8_t sig_len = buf[27];
    if (sig_len == 0u || sig_len > ATT1_MAX_SIG_LEN || len != (size_t)(28u + sig_len)) {
        return false;
    }
    out->version = buf[1];
    out->session_id = att1_rd_be32(&buf[2]);
    memcpy(out->host_nonce, &buf[6], ATT1_NONCE_LEN);
    out->host_time = att1_rd_be32(&buf[22]);
    out->ping_index = buf[26];
    out->sig_len = sig_len;
    memset(out->sig, 0, sizeof(out->sig));
    memcpy(out->sig, &buf[28], sig_len);
    return true;
}

bool att1_parse_checkin(const uint8_t *buf, size_t len, att1_checkin_t *out) {
    if (!buf || !out || len < 37u || len > ATT1_MAX_CHECKIN_WIRE) {
        return false;
    }
    if (buf[0] != ATT1_MSG_CHECKIN || buf[1] != ATT1_PROTO_VERSION) {
        return false;
    }
    uint8_t sig_len = buf[36];
    if (sig_len == 0u || sig_len > ATT1_MAX_SIG_LEN || len != (size_t)(37u + sig_len)) {
        return false;
    }
    out->version = buf[1];
    out->session_id = att1_rd_be32(&buf[2]);
    memcpy(out->nonce, &buf[6], ATT1_NONCE_LEN);
    memcpy(out->tag, &buf[22], ATT1_TAG_LEN);
    out->counter = att1_rd_be32(&buf[30]);
    out->rssi = (int8_t)buf[34];
    out->ping = buf[35];
    out->sig_len = sig_len;
    memset(out->sig, 0, sizeof(out->sig));
    memcpy(out->sig, &buf[37], sig_len);
    return true;
}

bool att1_parse_receipt(const uint8_t *buf, size_t len, att1_receipt_t *out) {
    if (!buf || !out || len < 20u || len > 92u) {
        return false;
    }
    if (buf[0] != ATT1_MSG_RECEIPT || buf[1] > ATT1_RES_BUSY_RETRY) {
        return false;
    }
    uint8_t sig_len = buf[19];
    if (sig_len == 0u || sig_len > ATT1_MAX_SIG_LEN || len != (size_t)(20u + sig_len)) {
        return false;
    }
    out->result = buf[1];
    out->session_id = att1_rd_be32(&buf[2]);
    memcpy(out->tag, &buf[6], ATT1_TAG_LEN);
    out->ping = buf[14];
    out->host_time = att1_rd_be32(&buf[15]);
    out->sig_len = sig_len;
    memset(out->sig, 0, sizeof(out->sig));
    memcpy(out->sig, &buf[20], sig_len);
    return true;
}

void att1_compute_student_tag(
    const uint8_t pubkey[ATT1_PUBKEY_LEN],
    uint32_t session_id,
    uint8_t out_tag[ATT1_TAG_LEN]
) {
    static const uint8_t prefix[3] = {'T', 'A', 'G'};
    uint8_t sid[4];
    uint8_t digest[32];
    att1_wr_be32(sid, session_id);

    att1_sha256_ctx_t ctx;
    att1_sha256_init(&ctx);
    att1_sha256_update(&ctx, prefix, sizeof(prefix));
    att1_sha256_update(&ctx, pubkey, ATT1_PUBKEY_LEN);
    att1_sha256_update(&ctx, sid, sizeof(sid));
    att1_sha256_final(&ctx, digest);

    memcpy(out_tag, digest, ATT1_TAG_LEN);
    att1_secure_zero(digest, sizeof(digest));
}

void att1_compute_log_hash(
    const uint8_t prev_hash[32],
    uint32_t seq,
    uint32_t host_time,
    uint16_t flags,
    int8_t effective_rssi,
    const uint8_t *raw_checkin,
    uint16_t raw_len,
    uint8_t out_hash[32]
) {
    static const uint8_t domain[8] = {'A', 'T', 'T', '1', '-', 'L', 'O', 'G'};
    uint8_t hdr[13];
    att1_wr_be32(&hdr[0], seq);
    att1_wr_be32(&hdr[4], host_time);
    att1_wr_be16(&hdr[8], flags);
    hdr[10] = (uint8_t)effective_rssi;
    att1_wr_be16(&hdr[11], raw_len);

    att1_sha256_ctx_t ctx;
    att1_sha256_init(&ctx);
    att1_sha256_update(&ctx, domain, sizeof(domain));
    att1_sha256_update(&ctx, prev_hash, 32);
    att1_sha256_update(&ctx, hdr, sizeof(hdr));
    att1_sha256_update(&ctx, raw_checkin, raw_len);
    att1_sha256_final(&ctx, out_hash);
}

bool att1_session_can_transition(att1_session_state_t from, att1_session_state_t to) {
    switch (from) {
        case ATT1_SESSION_CONFIGURED:
            return to == ATT1_SESSION_WINDOW_OPEN || to == ATT1_SESSION_FINALIZED;
        case ATT1_SESSION_WINDOW_OPEN:
            return to == ATT1_SESSION_WINDOW_CLOSED;
        case ATT1_SESSION_WINDOW_CLOSED:
            return to == ATT1_SESSION_WINDOW_OPEN || to == ATT1_SESSION_FINALIZED;
        case ATT1_SESSION_FINALIZED:
            return false;
        default:
            return false;
    }
}

bool att1_nonce_issue(
    att1_nonce_slot_t slots[ATT1_MAX_SLOTS],
    size_t max_slots,
    uint16_t conn_handle,
    const uint8_t nonce[ATT1_NONCE_LEN],
    uint32_t now_sec,
    uint8_t ping_index
) {
    if (!slots || !nonce || max_slots == 0 || max_slots > ATT1_MAX_SLOTS) {
        return false;
    }
    size_t free_idx = max_slots;
    for (size_t i = 0; i < max_slots; ++i) {
        if (slots[i].in_use && slots[i].conn_handle == conn_handle) {
            free_idx = i;
            break;
        }
        if (!slots[i].in_use && free_idx == max_slots) {
            free_idx = i;
        }
    }
    if (free_idx == max_slots) {
        return false; /* Host busy: all connection slots occupied */
    }
    slots[free_idx].in_use = true;
    slots[free_idx].conn_handle = conn_handle;
    memcpy(slots[free_idx].nonce, nonce, ATT1_NONCE_LEN);
    slots[free_idx].issued_at = now_sec;
    slots[free_idx].ping_index = ping_index;
    return true;
}

bool att1_nonce_consume(
    att1_nonce_slot_t slots[ATT1_MAX_SLOTS],
    size_t max_slots,
    uint16_t conn_handle,
    const uint8_t nonce[ATT1_NONCE_LEN],
    uint32_t now_sec,
    uint8_t expected_ping,
    uint32_t *out_age_sec
) {
    if (!slots || !nonce || max_slots == 0 || max_slots > ATT1_MAX_SLOTS) {
        return false;
    }
    for (size_t i = 0; i < max_slots; ++i) {
        if (slots[i].in_use && slots[i].conn_handle == conn_handle) {
            /* One-shot consumption: always invalidate slot immediately */
            bool match = ct_eq(slots[i].nonce, nonce, ATT1_NONCE_LEN) &&
                         slots[i].ping_index == expected_ping;
            uint32_t issued = slots[i].issued_at;
            att1_secure_zero(&slots[i], sizeof(slots[i]));

            if (!match || now_sec < issued) {
                return false;
            }
            uint32_t age = now_sec - issued;
            if (age > ATT1_NONCE_TTL_SEC) {
                return false;
            }
            if (out_age_sec) {
                *out_age_sec = age;
            }
            return true;
        }
    }
    return false;
}

void att1_nonce_evict_idle(
    att1_nonce_slot_t slots[ATT1_MAX_SLOTS],
    size_t max_slots,
    uint32_t now_sec,
    uint32_t idle_timeout_sec
) {
    if (!slots || max_slots > ATT1_MAX_SLOTS) {
        return;
    }
    for (size_t i = 0; i < max_slots; ++i) {
        if (slots[i].in_use && now_sec >= slots[i].issued_at &&
            (now_sec - slots[i].issued_at) > idle_timeout_sec) {
            att1_secure_zero(&slots[i], sizeof(slots[i]));
        }
    }
}
