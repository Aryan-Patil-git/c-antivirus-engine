#include "crypto/sha256.h"
#include "db/sigdb.h"
#include "scanner/engine.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_usage(const char *prog) {
    fprintf(stderr,
            "Usage:\n"
            "  %s scan <path> [--db <file>] [--quarantine <dir>] [--bufsize <bytes>]\n"
            "  %s hash <file>\n"
            "  %s db-info <db_file>\n",
            prog, prog, prog);
}

static const char *verdict_str(ScanVerdict v) {
    switch (v) {
        case SCAN_CLEAN:      return "CLEAN";
        case SCAN_INFECTED:   return "INFECTED";
        case SCAN_SUSPICIOUS: return "SUSPICIOUS";
        case SCAN_SKIPPED:    return "SKIPPED";
        case SCAN_ERROR:      return "ERROR";
    }
    return "UNKNOWN";
}

static void cli_report_cb(const char *file_path, const FileScanResult *res, void *ctx) {
    (void)ctx;
    if (res->verdict == SCAN_INFECTED || res->verdict == SCAN_SUSPICIOUS) {
        printf("[%s] %s  sig=%s (%s @ offset %lu)  sha256=%.16s...  entropy=%.2f%s\n",
               verdict_str(res->verdict),
               file_path,
               res->signature_name,
               res->match_kind,
               (unsigned long)res->match_offset,
               res->sha256_hex,
               res->entropy,
               res->quarantined ? "  [QUARANTINED]" : "");
    }
}

int main(int argc, char **argv) {
    if (argc < 3) {
        print_usage(argv[0]);
        return 1;
    }

    if (strcmp(argv[1], "hash") == 0) {
        SignatureDb db;
        sigdb_init(&db);
        ScanOptions opts;
        scan_options_default(&opts);
        FileScanResult res;
        if (av_scan_file(&db, &opts, argv[2], &res) != 0) {
            fprintf(stderr, "Error: could not read '%s'\n", argv[2]);
            sigdb_free(&db);
            return 1;
        }
        printf("%s  %s  (bytes=%lu, entropy=%.3f, format=%s)\n",
               res.sha256_hex, argv[2], (unsigned long)res.bytes_scanned,
               res.entropy, heuristics_format_name(res.format));
        sigdb_free(&db);
        return 0;
    }

    if (strcmp(argv[1], "db-info") == 0) {
        SignatureDb db;
        sigdb_init(&db);
        int loaded = sigdb_load_file(&db, argv[2]);
        if (loaded < 0) {
            fprintf(stderr, "Error: failed to load signature DB '%s'\n", argv[2]);
            sigdb_free(&db);
            return 1;
        }
        printf("Signature DB: %s\n", argv[2]);
        printf("  SHA-256 hashes : %lu\n", (unsigned long)db.hash_count);
        printf("  Hex patterns   : %lu (max len=%lu bytes)\n",
               (unsigned long)db.pattern_count, (unsigned long)db.max_pattern_len);
        sigdb_free(&db);
        return 0;
    }

    if (strcmp(argv[1], "scan") == 0) {
        const char *target = argv[2];
        const char *db_path = "signatures/default.db";
        ScanOptions opts;
        scan_options_default(&opts);

        for (int i = 3; i < argc; ++i) {
            if (strcmp(argv[i], "--db") == 0 && i + 1 < argc) {
                db_path = argv[++i];
            } else if (strcmp(argv[i], "--quarantine") == 0 && i + 1 < argc) {
                opts.quarantine_dir = argv[++i];
            } else if (strcmp(argv[i], "--bufsize") == 0 && i + 1 < argc) {
                opts.io_buffer_capacity = (size_t)strtoul(argv[++i], NULL, 0);
            }
        }

        SignatureDb db;
        sigdb_init(&db);
        if (sigdb_load_file(&db, db_path) < 0) {
            fprintf(stderr, "Error: could not load signature DB '%s'\n", db_path);
            sigdb_free(&db);
            return 1;
        }

        ScanSummary summary;
        if (av_scan_path(&db, &opts, target, cli_report_cb, NULL, &summary) != 0) {
            fprintf(stderr, "Error: failed to walk '%s'\n", target);
            sigdb_free(&db);
            return 1;
        }

        printf("\n=== Scan Summary ===\n");
        printf("Files scanned : %lu (%lu bytes)\n",
               (unsigned long)summary.files_scanned, (unsigned long)summary.total_bytes);
        printf("Clean         : %lu\n", (unsigned long)summary.files_clean);
        printf("Infected      : %lu\n", (unsigned long)summary.files_infected);
        printf("Suspicious    : %lu\n", (unsigned long)summary.files_suspicious);
        printf("Skipped/Error : %lu / %lu\n",
               (unsigned long)summary.files_skipped, (unsigned long)summary.files_error);

        sigdb_free(&db);
        return (summary.files_infected > 0) ? 2 : 0;
    }

    print_usage(argv[0]);
    return 1;
}
