#include "flash_log.h"
#include "sha256.h"
#include <string.h>

void att1_flash_log_init(att1_flash_log_t *log, uint8_t *backing, size_t capacity) {
    if (!log) {
        return;
    }
    log->storage = backing;
    log->capacity = capacity;
    log->write_offset = 0;
    log->record_count = 0;
    memset(log->head_hash, 0, sizeof(log->head_hash));
}

bool att1_flash_log_read_at(
    const att1_flash_log_t *log,
    size_t offset,
    att1_flash_record_t *out,
    size_t *next_offset
) {
    if (!log || !log->storage || !out) {
        return false;
    }
    if (offset + ATT1_FLASH_HDR_LEN + ATT1_FLASH_CRC_LEN > log->capacity) {
        return false;
    }
    const uint8_t *p = log->storage + offset;
    if (att1_rd_be32(&p[0]) != ATT1_FLASH_MAGIC) {
        return false;
    }
    uint16_t raw_len = att1_rd_be16(&p[15]);
    if (raw_len < 37u || raw_len > ATT1_MAX_CHECKIN_WIRE) {
        return false;
    }
    size_t total_len = ATT1_FLASH_HDR_LEN + (size_t)raw_len + ATT1_FLASH_CRC_LEN;
    if (offset + total_len > log->capacity) {
        return false;
    }

    uint32_t stored_crc = att1_rd_be32(&p[ATT1_FLASH_HDR_LEN + raw_len]);
    uint32_t calc_crc = att1_crc32(p, ATT1_FLASH_HDR_LEN + raw_len);
    if (stored_crc != calc_crc) {
        return false;
    }

    out->seq = att1_rd_be32(&p[4]);
    out->host_time = att1_rd_be32(&p[8]);
    out->flags = att1_rd_be16(&p[12]);
    out->effective_rssi = (int8_t)p[14];
    out->raw_len = raw_len;
    memcpy(out->prev_hash, &p[17], 32);
    memcpy(out->record_hash, &p[49], 32);
    memcpy(out->raw_checkin, &p[81], raw_len);

    if (next_offset) {
        *next_offset = offset + total_len;
    }
    return true;
}

size_t att1_flash_log_recover(att1_flash_log_t *log) {
    if (!log || !log->storage) {
        return 0;
    }
    size_t offset = 0;
    uint32_t expected_seq = 0;
    uint8_t prev[32];
    memset(prev, 0, sizeof(prev));

    while (offset < log->capacity) {
        att1_flash_record_t rec;
        size_t next_off = 0;
        if (!att1_flash_log_read_at(log, offset, &rec, &next_off)) {
            break; /* Unwritten flash (0xFF) or torn tail from power loss */
        }
        if (rec.seq != expected_seq || memcmp(rec.prev_hash, prev, 32) != 0) {
            break;
        }
        uint8_t expected_hash[32];
        att1_compute_log_hash(
            prev,
            rec.seq,
            rec.host_time,
            rec.flags,
            rec.effective_rssi,
            rec.raw_checkin,
            rec.raw_len,
            expected_hash
        );
        if (memcmp(rec.record_hash, expected_hash, 32) != 0) {
            break;
        }
        memcpy(prev, expected_hash, 32);
        expected_seq += 1;
        offset = next_off;
    }

    log->write_offset = offset;
    log->record_count = expected_seq;
    memcpy(log->head_hash, prev, 32);
    return expected_seq;
}

bool att1_flash_log_append(
    att1_flash_log_t *log,
    uint32_t host_time,
    uint16_t flags,
    int8_t effective_rssi,
    const uint8_t *raw_checkin,
    uint16_t raw_len,
    uint8_t out_hash[32]
) {
    if (!log || !log->storage || !raw_checkin || raw_len < 37u || raw_len > ATT1_MAX_CHECKIN_WIRE) {
        return false;
    }
    size_t total_len = ATT1_FLASH_HDR_LEN + (size_t)raw_len + ATT1_FLASH_CRC_LEN;
    if (log->write_offset + total_len > log->capacity) {
        return false;
    }

    uint8_t rec_hash[32];
    att1_compute_log_hash(
        log->head_hash,
        log->record_count,
        host_time,
        flags,
        effective_rssi,
        raw_checkin,
        raw_len,
        rec_hash
    );

    uint8_t *p = log->storage + log->write_offset;
    att1_wr_be32(&p[0], ATT1_FLASH_MAGIC);
    att1_wr_be32(&p[4], log->record_count);
    att1_wr_be32(&p[8], host_time);
    att1_wr_be16(&p[12], flags);
    p[14] = (uint8_t)effective_rssi;
    att1_wr_be16(&p[15], raw_len);
    memcpy(&p[17], log->head_hash, 32);
    memcpy(&p[49], rec_hash, 32);
    memcpy(&p[81], raw_checkin, raw_len);

    uint32_t crc = att1_crc32(p, ATT1_FLASH_HDR_LEN + raw_len);
    att1_wr_be32(&p[ATT1_FLASH_HDR_LEN + raw_len], crc);

    log->write_offset += total_len;
    log->record_count += 1;
    memcpy(log->head_hash, rec_hash, 32);
    if (out_hash) {
        memcpy(out_hash, rec_hash, 32);
    }
    return true;
}

bool att1_flash_log_has_duplicate(
    const att1_flash_log_t *log,
    const uint8_t student_tag[ATT1_TAG_LEN],
    uint8_t ping_index,
    uint32_t *out_orig_host_time
) {
    if (!log || !student_tag) {
        return false;
    }
    size_t off = 0;
    while (off < log->write_offset) {
        att1_flash_record_t rec;
        size_t next_off = 0;
        if (!att1_flash_log_read_at(log, off, &rec, &next_off)) {
            break;
        }
        att1_checkin_t ci;
        if (att1_parse_checkin(rec.raw_checkin, rec.raw_len, &ci)) {
            if (ci.ping == ping_index && memcmp(ci.tag, student_tag, ATT1_TAG_LEN) == 0) {
                if (out_orig_host_time) {
                    *out_orig_host_time = rec.host_time;
                }
                return true;
            }
        }
        off = next_off;
    }
    return false;
}
