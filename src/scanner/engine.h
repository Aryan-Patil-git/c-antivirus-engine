#ifndef AV_ENGINE_H
#define AV_ENGINE_H

#include "../crypto/sha256.h"
#include "../db/sigdb.h"
#include "heuristics.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef enum {
    SCAN_CLEAN      = 0,
    SCAN_INFECTED   = 1,
    SCAN_SUSPICIOUS = 2,
    SCAN_SKIPPED    = 3,
    SCAN_ERROR      = 4
} ScanVerdict;

typedef struct {
    size_t   io_buffer_capacity; /* 0 -> default 64 KiB */
    uint64_t max_file_size;      /* 0 -> unlimited */
    double   entropy_threshold;  /* e.g. 7.5 for packed PE/ELF binaries */
    bool     check_heuristics;
    const char *quarantine_dir;  /* NULL -> report only */
} ScanOptions;

typedef struct {
    ScanVerdict  verdict;
    char         signature_name[SIG_NAME_MAX];
    char         match_kind[32]; /* "sha256", "pattern", "heuristic", "none" */
    uint64_t     match_offset;
    uint64_t     bytes_scanned;
    uint64_t     io_refills;
    double       entropy;
    BinaryFormat format;
    char         sha256_hex[SHA256_HEX_SIZE];
    bool         quarantined;
} FileScanResult;

typedef struct {
    uint64_t files_scanned;
    uint64_t files_clean;
    uint64_t files_infected;
    uint64_t files_suspicious;
    uint64_t files_skipped;
    uint64_t files_error;
    uint64_t total_bytes;
} ScanSummary;

typedef void (*ScanReportCallback)(const char *file_path, const FileScanResult *result, void *ctx);

void scan_options_default(ScanOptions *opts);
int  av_scan_file(const SignatureDb *db, const ScanOptions *opts,
                  const char *file_path, FileScanResult *out_res);
int  av_scan_path(const SignatureDb *db, const ScanOptions *opts,
                  const char *root_path, ScanReportCallback on_result,
                  void *cb_ctx, ScanSummary *out_summary);

#endif /* AV_ENGINE_H */
