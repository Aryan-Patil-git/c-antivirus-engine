#include "engine.h"

#include "../fs/walker.h"
#include "../iobuf/iobuf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void scan_options_default(ScanOptions *opts) {
    if (!opts) {
        return;
    }
    memset(opts, 0, sizeof(*opts));
    opts->io_buffer_capacity = IOBUF_DEFAULT_CAPACITY;
    opts->max_file_size = 64u * 1024u * 1024u; /* 64 MiB default safety cap */
    opts->entropy_threshold = 7.5;
    opts->check_heuristics = true;
    opts->quarantine_dir = NULL;
}

static const char *path_basename(const char *path) {
    const char *slash = strrchr(path, '/');
    const char *bslash = strrchr(path, '\\');
    const char *sep = (slash > bslash) ? slash : bslash;
    return sep ? (sep + 1) : path;
}

static bool quarantine_file(const char *src_path, const char *quarantine_dir,
                            const char *sha256_hex) {
    if (!src_path || !quarantine_dir || !sha256_hex) {
        return false;
    }
    char dst_path[512];
    int n = snprintf(dst_path, sizeof(dst_path), "%s/%s_%.12s.quarantine",
                     quarantine_dir, path_basename(src_path), sha256_hex);
    if (n < 0 || (size_t)n >= sizeof(dst_path)) {
        return false;
    }

    FILE *in = fopen(src_path, "rb");
    if (!in) {
        return false;
    }
    FILE *out = fopen(dst_path, "wb");
    if (!out) {
        fclose(in);
        return false;
    }
    uint8_t tmp[4096];
    size_t r;
    bool ok = true;
    while ((r = fread(tmp, 1, sizeof(tmp), in)) > 0) {
        if (fwrite(tmp, 1, r, out) != r) {
            ok = false;
            break;
        }
    }
    fclose(in);
    fclose(out);
    if (!ok) {
        remove(dst_path);
        return false;
    }
    remove(src_path);
    return true;
}

int av_scan_file(const SignatureDb *db, const ScanOptions *opts,
                 const char *file_path, FileScanResult *out_res) {
    if (!db || !file_path || !out_res) {
        return -1;
    }
    ScanOptions local_opts;
    if (!opts) {
        scan_options_default(&local_opts);
        opts = &local_opts;
    }

    memset(out_res, 0, sizeof(*out_res));
    snprintf(out_res->match_kind, sizeof(out_res->match_kind), "none");

    size_t cap = opts->io_buffer_capacity ? opts->io_buffer_capacity : IOBUF_DEFAULT_CAPACITY;
    size_t overlap = (db->max_pattern_len > 1u) ? (db->max_pattern_len - 1u) : 0u;
    if (overlap >= cap) {
        cap = overlap + 4096u;
    }

    IoBuffer iobuf;
    if (iobuf_open(&iobuf, file_path, cap, overlap) != 0) {
        out_res->verdict = SCAN_ERROR;
        return -1;
    }

    Sha256Ctx sha;
    sha256_init(&sha);
    EntropyState ent;
    heuristics_init(&ent);

    bool pattern_hit = false;
    IoChunk chunk;
    int rc;
    while ((rc = iobuf_next_chunk(&iobuf, &chunk)) > 0) {
        if (opts->max_file_size > 0 && iobuf.total_read > opts->max_file_size) {
            iobuf_close(&iobuf);
            out_res->verdict = SCAN_SKIPPED;
            return 0;
        }

        /* Hash & entropy only over fresh bytes (never double-count overlap bytes) */
        const uint8_t *fresh_ptr = chunk.ptr + chunk.fresh_offset;
        sha256_update(&sha, fresh_ptr, chunk.fresh_len);
        if (opts->check_heuristics) {
            heuristics_update(&ent, fresh_ptr, chunk.fresh_len);
        }

        /* Pattern matching runs across the full sliding window (overlap + fresh)
         * so signatures split across chunk boundaries are still caught! */
        if (!pattern_hit) {
            size_t rel_off = 0;
            const char *hit = sigdb_match_buffer(db, chunk.ptr, chunk.len, &rel_off);
            if (hit) {
                pattern_hit = true;
                out_res->verdict = SCAN_INFECTED;
                snprintf(out_res->signature_name, sizeof(out_res->signature_name), "%s", hit);
                snprintf(out_res->match_kind, sizeof(out_res->match_kind), "pattern");
                out_res->match_offset = chunk.window_offset + (uint64_t)rel_off;
            }
        }
    }

    out_res->bytes_scanned = iobuf.total_read;
    out_res->io_refills = iobuf.refills;
    iobuf_close(&iobuf);

    if (rc < 0) {
        out_res->verdict = SCAN_ERROR;
        return -1;
    }

    uint8_t digest[SHA256_DIGEST_SIZE];
    sha256_final(&sha, digest);
    sha256_to_hex(digest, out_res->sha256_hex);

    if (opts->check_heuristics) {
        out_res->entropy = heuristics_shannon_entropy(&ent);
        out_res->format = ent.format;
    }

    /* Exact SHA-256 hash match takes highest precedence */
    const char *hash_hit = sigdb_lookup_hash(db, digest);
    if (hash_hit) {
        out_res->verdict = SCAN_INFECTED;
        snprintf(out_res->signature_name, sizeof(out_res->signature_name), "%s", hash_hit);
        snprintf(out_res->match_kind, sizeof(out_res->match_kind), "sha256");
        out_res->match_offset = 0;
    } else if (!pattern_hit) {
        if (opts->check_heuristics &&
            (ent.format == BIN_FORMAT_PE || ent.format == BIN_FORMAT_ELF) &&
            out_res->bytes_scanned >= 512u &&
            out_res->entropy >= opts->entropy_threshold) {
            out_res->verdict = SCAN_SUSPICIOUS;
            snprintf(out_res->signature_name, sizeof(out_res->signature_name),
                     "Heuristic.Packed.%s", heuristics_format_name(ent.format));
            snprintf(out_res->match_kind, sizeof(out_res->match_kind), "heuristic");
        } else {
            out_res->verdict = SCAN_CLEAN;
        }
    }

    if (out_res->verdict == SCAN_INFECTED && opts->quarantine_dir) {
        out_res->quarantined = quarantine_file(file_path, opts->quarantine_dir, out_res->sha256_hex);
    }

    return 0;
}

typedef struct {
    const SignatureDb  *db;
    const ScanOptions  *opts;
    ScanReportCallback  on_result;
    void               *cb_ctx;
    ScanSummary        *summary;
} WalkScanCtx;

static int visit_and_scan(const char *file_path, uint64_t file_size, void *user_ctx) {
    WalkScanCtx *wctx = (WalkScanCtx *)user_ctx;
    FileScanResult res;
    memset(&res, 0, sizeof(res));

    if (wctx->opts->max_file_size > 0 && file_size > wctx->opts->max_file_size) {
        res.verdict = SCAN_SKIPPED;
        snprintf(res.match_kind, sizeof(res.match_kind), "none");
        wctx->summary->files_skipped++;
    } else {
        av_scan_file(wctx->db, wctx->opts, file_path, &res);
        wctx->summary->files_scanned++;
        wctx->summary->total_bytes += res.bytes_scanned;
        switch (res.verdict) {
            case SCAN_CLEAN:      wctx->summary->files_clean++; break;
            case SCAN_INFECTED:   wctx->summary->files_infected++; break;
            case SCAN_SUSPICIOUS: wctx->summary->files_suspicious++; break;
            case SCAN_SKIPPED:    wctx->summary->files_skipped++; break;
            case SCAN_ERROR:      wctx->summary->files_error++; break;
        }
    }

    if (wctx->on_result) {
        wctx->on_result(file_path, &res, wctx->cb_ctx);
    }
    return 0;
}

int av_scan_path(const SignatureDb *db, const ScanOptions *opts,
                 const char *root_path, ScanReportCallback on_result,
                 void *cb_ctx, ScanSummary *out_summary) {
    if (!db || !root_path) {
        return -1;
    }
    ScanOptions local_opts;
    if (!opts) {
        scan_options_default(&local_opts);
        opts = &local_opts;
    }
    ScanSummary summary;
    memset(&summary, 0, sizeof(summary));

    WalkScanCtx wctx;
    wctx.db = db;
    wctx.opts = opts;
    wctx.on_result = on_result;
    wctx.cb_ctx = cb_ctx;
    wctx.summary = &summary;

    int rc = fs_walk_path(root_path, visit_and_scan, &wctx);
    if (out_summary) {
        *out_summary = summary;
    }
    return rc;
}
