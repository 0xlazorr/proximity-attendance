#ifndef ATT1_SHA256_H
#define ATT1_SHA256_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t buf[64];
    size_t buflen;
} att1_sha256_ctx_t;

void att1_secure_zero(void *ptr, size_t len);
void att1_sha256_init(att1_sha256_ctx_t *ctx);
void att1_sha256_update(att1_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void att1_sha256_final(att1_sha256_ctx_t *ctx, uint8_t out[32]);
uint32_t att1_crc32(const uint8_t *data, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* ATT1_SHA256_H */
