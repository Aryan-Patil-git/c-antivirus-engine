#include "heuristics.h"

#include <math.h>
#include <string.h>

void heuristics_init(EntropyState *st) {
    if (!st) {
        return;
    }
    memset(st, 0, sizeof(*st));
}

void heuristics_update(EntropyState *st, const uint8_t *data, size_t len) {
    if (!st || !data || len == 0) {
        return;
    }
    if (!st->header_checked) {
        st->header_checked = true;
        if (len >= 4 && data[0] == 0x7Fu && data[1] == 'E' && data[2] == 'L' && data[3] == 'F') {
            st->format = BIN_FORMAT_ELF;
        } else if (len >= 2 && data[0] == 'M' && data[1] == 'Z') {
            st->format = BIN_FORMAT_PE;
        }
    }
    for (size_t i = 0; i < len; ++i) {
        st->freq[data[i]]++;
    }
    st->total_bytes += (uint64_t)len;
}

double heuristics_shannon_entropy(const EntropyState *st) {
    if (!st || st->total_bytes == 0) {
        return 0.0;
    }
    double entropy = 0.0;
    double inv_total = 1.0 / (double)st->total_bytes;
    for (int i = 0; i < 256; ++i) {
        if (st->freq[i] == 0) {
            continue;
        }
        double p = (double)st->freq[i] * inv_total;
        entropy -= p * log2(p);
    }
    return entropy;
}

const char *heuristics_format_name(BinaryFormat fmt) {
    switch (fmt) {
        case BIN_FORMAT_PE:  return "PE/MZ";
        case BIN_FORMAT_ELF: return "ELF";
        default:             return "generic";
    }
}
