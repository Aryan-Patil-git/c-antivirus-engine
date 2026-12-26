#ifndef AV_SIGDB_H
#define AV_SIGDB_H

#include "../crypto/sha256.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SIG_NAME_MAX     96u
#define SIG_PATTERN_MAX  256u

typedef struct {
    char    name[SIG_NAME_MAX];
    uint8_t digest[SHA256_DIGEST_SIZE];
    bool    occupied;
} HashSigEntry;

typedef struct {
    char    name[SIG_NAME_MAX];
    uint8_t bytes[SIG_PATTERN_MAX];
    uint8_t mask[SIG_PATTERN_MAX]; /* 1 = exact byte match, 0 = wildcard '??' */
    size_t  len;
} PatternSig;

typedef struct {
    HashSigEntry *hash_table;
    size_t        hash_capacity;
    size_t        hash_count;

    PatternSig   *patterns;
    size_t        pattern_count;
    size_t        pattern_capacity;
    size_t        max_pattern_len;
} SignatureDb;

int  sigdb_init(SignatureDb *db);
void sigdb_free(SignatureDb *db);
int  sigdb_add_hash_hex(SignatureDb *db, const char *name, const char *hex_sha256);
int  sigdb_add_pattern_hex(SignatureDb *db, const char *name, const char *hex_pattern);
int  sigdb_load_file(SignatureDb *db, const char *path);

const char *sigdb_lookup_hash(const SignatureDb *db, const uint8_t digest[SHA256_DIGEST_SIZE]);
const char *sigdb_match_buffer(const SignatureDb *db, const uint8_t *buf, size_t len,
                               size_t *out_match_offset);

#endif /* AV_SIGDB_H */
