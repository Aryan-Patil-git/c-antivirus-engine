#ifndef AV_HEURISTICS_H
#define AV_HEURISTICS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    BIN_FORMAT_OTHER = 0,
    BIN_FORMAT_PE    = 1,
    BIN_FORMAT_ELF   = 2
} BinaryFormat;

typedef struct {
    uint64_t     freq[256];
    uint64_t     total_bytes;
    BinaryFormat format;
    bool         header_checked;
} EntropyState;

void         heuristics_init(EntropyState *st);
void         heuristics_update(EntropyState *st, const uint8_t *data, size_t len);
double       heuristics_shannon_entropy(const EntropyState *st);
const char  *heuristics_format_name(BinaryFormat fmt);

#endif /* AV_HEURISTICS_H */
