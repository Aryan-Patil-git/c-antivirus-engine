#include "sigdb.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static uint64_t digest_slot_hash(const uint8_t d[SHA256_DIGEST_SIZE]) {
    uint64_t h = 1469598103934665603ULL;
    for (size_t i = 0; i < SHA256_DIGEST_SIZE; ++i) {
        h ^= d[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static int sigdb_rehash(SignatureDb *db, size_t new_cap) {
    HashSigEntry *table = (HashSigEntry *)calloc(new_cap, sizeof(HashSigEntry));
    if (!table) {
        return -1;
    }
    for (size_t i = 0; i < db->hash_capacity; ++i) {
        if (!db->hash_table[i].occupied) {
            continue;
        }
        size_t idx = (size_t)(digest_slot_hash(db->hash_table[i].digest) % new_cap);
        while (table[idx].occupied) {
            idx = (idx + 1u) % new_cap;
        }
        table[idx] = db->hash_table[i];
    }
    free(db->hash_table);
    db->hash_table = table;
    db->hash_capacity = new_cap;
    return 0;
}

int sigdb_init(SignatureDb *db) {
    if (!db) {
        return -1;
    }
    memset(db, 0, sizeof(*db));
    return sigdb_rehash(db, 64u);
}

void sigdb_free(SignatureDb *db) {
    if (!db) {
        return;
    }
    free(db->hash_table);
    free(db->patterns);
    memset(db, 0, sizeof(*db));
}

int sigdb_add_hash_hex(SignatureDb *db, const char *name, const char *hex_sha256) {
    if (!db || !name || !hex_sha256 || strlen(hex_sha256) != 64u) {
        return -1;
    }
    uint8_t digest[SHA256_DIGEST_SIZE];
    for (size_t i = 0; i < SHA256_DIGEST_SIZE; ++i) {
        int hi = hex_nibble(hex_sha256[i * 2]);
        int lo = hex_nibble(hex_sha256[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        digest[i] = (uint8_t)((hi << 4) | lo);
    }

    if ((db->hash_count + 1u) * 10u >= db->hash_capacity * 7u) {
        if (sigdb_rehash(db, db->hash_capacity * 2u) != 0) {
            return -1;
        }
    }

    size_t idx = (size_t)(digest_slot_hash(digest) % db->hash_capacity);
    while (db->hash_table[idx].occupied) {
        if (memcmp(db->hash_table[idx].digest, digest, SHA256_DIGEST_SIZE) == 0) {
            snprintf(db->hash_table[idx].name, SIG_NAME_MAX, "%s", name);
            return 0;
        }
        idx = (idx + 1u) % db->hash_capacity;
    }

    db->hash_table[idx].occupied = true;
    memcpy(db->hash_table[idx].digest, digest, SHA256_DIGEST_SIZE);
    snprintf(db->hash_table[idx].name, SIG_NAME_MAX, "%s", name);
    db->hash_count++;
    return 0;
}

int sigdb_add_pattern_hex(SignatureDb *db, const char *name, const char *hex_pattern) {
    if (!db || !name || !hex_pattern) {
        return -1;
    }
    PatternSig sig;
    memset(&sig, 0, sizeof(sig));
    snprintf(sig.name, SIG_NAME_MAX, "%s", name);

    const char *p = hex_pattern;
    while (*p) {
        while (*p && isspace((unsigned char)*p)) {
            p++;
        }
        if (!*p) {
            break;
        }
        if (!p[1] || sig.len >= SIG_PATTERN_MAX) {
            return -1;
        }
        if (p[0] == '?' && p[1] == '?') {
            sig.bytes[sig.len] = 0;
            sig.mask[sig.len] = 0;
        } else {
            int hi = hex_nibble(p[0]);
            int lo = hex_nibble(p[1]);
            if (hi < 0 || lo < 0) {
                return -1;
            }
            sig.bytes[sig.len] = (uint8_t)((hi << 4) | lo);
            sig.mask[sig.len] = 1;
        }
        sig.len++;
        p += 2;
    }

    if (sig.len == 0) {
        return -1;
    }

    if (db->pattern_count == db->pattern_capacity) {
        size_t new_cap = (db->pattern_capacity == 0) ? 16u : db->pattern_capacity * 2u;
        PatternSig *grown = (PatternSig *)realloc(db->patterns, new_cap * sizeof(PatternSig));
        if (!grown) {
            return -1;
        }
        db->patterns = grown;
        db->pattern_capacity = new_cap;
    }

    db->patterns[db->pattern_count++] = sig;
    if (sig.len > db->max_pattern_len) {
        db->max_pattern_len = sig.len;
    }
    return 0;
}

int sigdb_load_file(SignatureDb *db, const char *path) {
    if (!db || !path) {
        return -1;
    }
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return -1;
    }
    char line[1024];
    int loaded = 0;
    while (fgets(line, sizeof(line), fp)) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }
        char *s = line;
        while (*s && isspace((unsigned char)*s)) {
            s++;
        }
        if (*s == '\0' || *s == '#') {
            continue;
        }
        char *sep1 = strchr(s, ':');
        if (!sep1) {
            continue;
        }
        *sep1 = '\0';
        char *sep2 = strchr(sep1 + 1, ':');
        if (!sep2) {
            continue;
        }
        *sep2 = '\0';

        const char *kind = s;
        const char *name = sep1 + 1;
        const char *val  = sep2 + 1;
        if (strcmp(kind, "SHA256") == 0) {
            if (sigdb_add_hash_hex(db, name, val) == 0) {
                loaded++;
            }
        } else if (strcmp(kind, "HEX") == 0) {
            if (sigdb_add_pattern_hex(db, name, val) == 0) {
                loaded++;
            }
        }
    }
    fclose(fp);
    return loaded;
}

const char *sigdb_lookup_hash(const SignatureDb *db, const uint8_t digest[SHA256_DIGEST_SIZE]) {
    if (!db || !db->hash_table || db->hash_capacity == 0) {
        return NULL;
    }
    size_t idx = (size_t)(digest_slot_hash(digest) % db->hash_capacity);
    for (size_t probes = 0; probes < db->hash_capacity; ++probes) {
        const HashSigEntry *e = &db->hash_table[idx];
        if (!e->occupied) {
            return NULL;
        }
        if (memcmp(e->digest, digest, SHA256_DIGEST_SIZE) == 0) {
            return e->name;
        }
        idx = (idx + 1u) % db->hash_capacity;
    }
    return NULL;
}

const char *sigdb_match_buffer(const SignatureDb *db, const uint8_t *buf, size_t len,
                               size_t *out_match_offset) {
    if (!db || !buf || len == 0) {
        return NULL;
    }
    for (size_t s = 0; s < db->pattern_count; ++s) {
        const PatternSig *sig = &db->patterns[s];
        if (sig->len == 0 || sig->len > len) {
            continue;
        }
        size_t limit = len - sig->len;
        for (size_t i = 0; i <= limit; ++i) {
            if (sig->mask[0] && buf[i] != sig->bytes[0]) {
                continue;
            }
            bool matched = true;
            for (size_t j = 1; j < sig->len; ++j) {
                if (sig->mask[j] && buf[i + j] != sig->bytes[j]) {
                    matched = false;
                    break;
                }
            }
            if (matched) {
                if (out_match_offset) {
                    *out_match_offset = i;
                }
                return sig->name;
            }
        }
    }
    return NULL;
}
