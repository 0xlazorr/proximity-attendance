#ifndef ATT1_FLASH_LOG_H
#define ATT1_FLASH_LOG_H

#include "protocol.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Fixed-format flash record header (4B magic + 4B seq + 4B host_time + 2B flags + 1B rssi + 2B raw_len + 32B prev_hash + 32B rec_hash + 4B crc32 = 85B + raw_checkin <= 194B) */
#define ATT1_FLASH_MAGIC        0x41544C31u /* "ATL1" */
#define ATT1_FLASH_HDR_LEN      81u
#define ATT1_FLASH_CRC_LEN      4u
#define ATT1_FLASH_MAX_RECORD   (ATT1_FLASH_HDR_LEN + ATT1_MAX_CHECKIN_WIRE + ATT1_FLASH_CRC_LEN)

typedef struct {
    uint8_t *storage;
    size_t   capacity;
    size_t   write_offset;
    uint32_t record_count;
    uint8_t  head_hash[32];
} att1_flash_log_t;

typedef struct {
    uint32_t seq;
    uint32_t host_time;
    uint16_t flags;
    int8_t   effective_rssi;
    uint16_t raw_len;
    uint8_t  raw_checkin[ATT1_MAX_CHECKIN_WIRE];
    uint8_t  prev_hash[32];
    uint8_t  record_hash[32];
} att1_flash_record_t;

void att1_flash_log_init(att1_flash_log_t *log, uint8_t *backing, size_t capacity);
size_t att1_flash_log_recover(att1_flash_log_t *log);
bool att1_flash_log_append(
    att1_flash_log_t *log,
    uint32_t host_time,
    uint16_t flags,
    int8_t effective_rssi,
    const uint8_t *raw_checkin,
    uint16_t raw_len,
    uint8_t out_hash[32]
);
bool att1_flash_log_has_duplicate(
    const att1_flash_log_t *log,
    const uint8_t student_tag[ATT1_TAG_LEN],
    uint8_t ping_index,
    uint32_t *out_orig_host_time
);
bool att1_flash_log_read_at(
    const att1_flash_log_t *log,
    size_t offset,
    att1_flash_record_t *out,
    size_t *next_offset
);

#ifdef __cplusplus
}
#endif

#endif /* ATT1_FLASH_LOG_H */
