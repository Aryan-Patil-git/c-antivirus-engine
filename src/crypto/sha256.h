#ifndef AV_SHA256_H
#define AV_SHA256_H

#include <stddef.h>
#include <stdint.h>

#define SHA256_DIGEST_SIZE 32u
#define SHA256_HEX_SIZE    65u

typedef struct {
    uint32_t state[8];
    uint64_t bit_count;
    uint8_t  block[64];
    size_t   block_len;
} Sha256Ctx;

void sha256_init(Sha256Ctx *ctx);
void sha256_update(Sha256Ctx *ctx, const uint8_t *data, size_t len);
void sha256_final(Sha256Ctx *ctx, uint8_t out_digest[SHA256_DIGEST_SIZE]);
void sha256_to_hex(const uint8_t digest[SHA256_DIGEST_SIZE], char out_hex[SHA256_HEX_SIZE]);
void sha256_bytes(const uint8_t *data, size_t len, uint8_t out_digest[SHA256_DIGEST_SIZE]);

#endif /* AV_SHA256_H */
