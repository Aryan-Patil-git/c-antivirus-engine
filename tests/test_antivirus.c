#include "../src/crypto/sha256.h"
#include "../src/db/sigdb.h"
#include "../src/fs/walker.h"
#include "../src/iobuf/iobuf.h"
#include "../src/scanner/engine.h"
#include "../src/scanner/heuristics.h"

#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#define av_mkdir(p) _mkdir(p)
#else
#include <sys/stat.h>
#define av_mkdir(p) mkdir((p), 0755)
#endif

static void write_bin_file(const char *path, const uint8_t *data, size_t len) {
    FILE *fp = fopen(path, "wb");
    assert(fp != NULL);
    if (len > 0) {
        assert(fwrite(data, 1, len, fp) == len);
    }
    fclose(fp);
}

static void test_sha256_nist_vectors(void) {
    uint8_t digest[SHA256_DIGEST_SIZE];
    char hex[SHA256_HEX_SIZE];

    sha256_bytes((const uint8_t *)"", 0, digest);
    sha256_to_hex(digest, hex);
    assert(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);

    sha256_bytes((const uint8_t *)"abc", 3, digest);
    sha256_to_hex(digest, hex);
    assert(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

    const char *msg = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    sha256_bytes((const uint8_t *)msg, strlen(msg), digest);
    sha256_to_hex(digest, hex);
    assert(strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0);

    printf("  [PASS] test_sha256_nist_vectors\n");
}

static void test_iobuf_chunk_boundary_detection(void) {
    /* Place an 8-byte wildcard signature straddling a tiny 16-byte IoBuffer boundary! */
    const char *path = "build/test_sandbox/boundary.bin";
    uint8_t payload[64];
    memset(payload, 0x41, sizeof(payload));
    /* Put signature DE AD 12 34 BE EF CA FE at offset 12..19 (straddling 16-byte boundary) */
    payload[12] = 0xDE;
    payload[13] = 0xAD;
    payload[14] = 0x12;
    payload[15] = 0x34;
    payload[16] = 0xBE;
    payload[17] = 0xEF;
    payload[18] = 0xCA;
    payload[19] = 0xFE;
    write_bin_file(path, payload, sizeof(payload));

    SignatureDb db;
    assert(sigdb_init(&db) == 0);
    assert(sigdb_add_pattern_hex(&db, "Boundary.Wildcard.Sig", "DE AD ?? ?? BE EF CA FE") == 0);

    ScanOptions opts;
    scan_options_default(&opts);
    opts.io_buffer_capacity = 16u; /* Force multiple refills with 7-byte sliding overlap */

    FileScanResult res;
    assert(av_scan_file(&db, &opts, path, &res) == 0);
    assert(res.verdict == SCAN_INFECTED);
    assert(strcmp(res.signature_name, "Boundary.Wildcard.Sig") == 0);
    assert(strcmp(res.match_kind, "pattern") == 0);
    assert(res.match_offset == 12u);
    assert(res.bytes_scanned == 64u);
    assert(res.io_refills > 1u);

    /* Confirm streaming SHA-256 with overlap did NOT double-count overlap bytes */
    uint8_t expected_digest[SHA256_DIGEST_SIZE];
    char expected_hex[SHA256_HEX_SIZE];
    sha256_bytes(payload, sizeof(payload), expected_digest);
    sha256_to_hex(expected_digest, expected_hex);
    assert(strcmp(res.sha256_hex, expected_hex) == 0);

    sigdb_free(&db);
    printf("  [PASS] test_iobuf_chunk_boundary_detection (refills=%lu, offset=%lu)\n",
           (unsigned long)res.io_refills, (unsigned long)res.match_offset);
}

static void test_sha256_hash_signature_and_clean_file(void) {
    const char *bad_path = "build/test_sandbox/hash_bad.bin";
    const char *clean_path = "build/test_sandbox/clean.txt";
    const uint8_t bad_data[] = "benign-synthetic-hash-target-payload-v1";
    const uint8_t clean_data[] = "Hello world, completely normal text file.\n";

    write_bin_file(bad_path, bad_data, sizeof(bad_data) - 1u);
    write_bin_file(clean_path, clean_data, sizeof(clean_data) - 1u);

    uint8_t digest[SHA256_DIGEST_SIZE];
    char hex[SHA256_HEX_SIZE];
    sha256_bytes(bad_data, sizeof(bad_data) - 1u, digest);
    sha256_to_hex(digest, hex);

    SignatureDb db;
    assert(sigdb_init(&db) == 0);
    assert(sigdb_add_hash_hex(&db, "Synthetic.Hash.Match", hex) == 0);

    ScanOptions opts;
    scan_options_default(&opts);

    FileScanResult res_bad, res_clean;
    assert(av_scan_file(&db, &opts, bad_path, &res_bad) == 0);
    assert(res_bad.verdict == SCAN_INFECTED);
    assert(strcmp(res_bad.signature_name, "Synthetic.Hash.Match") == 0);
    assert(strcmp(res_bad.match_kind, "sha256") == 0);

    assert(av_scan_file(&db, &opts, clean_path, &res_clean) == 0);
    assert(res_clean.verdict == SCAN_CLEAN);

    sigdb_free(&db);
    printf("  [PASS] test_sha256_hash_signature_and_clean_file\n");
}

static void test_entropy_heuristics_packed_elf(void) {
    const char *elf_path = "build/test_sandbox/packed_elf.bin";
    uint8_t buf[2048];
    /* Valid ELF header + uniform distribution of all 256 byte values -> entropy ~ 8.0 */
    buf[0] = 0x7Fu;
    buf[1] = 'E';
    buf[2] = 'L';
    buf[3] = 'F';
    for (size_t i = 4; i < sizeof(buf); ++i) {
        buf[i] = (uint8_t)(i & 0xFFu);
    }
    write_bin_file(elf_path, buf, sizeof(buf));

    SignatureDb db;
    assert(sigdb_init(&db) == 0);

    ScanOptions opts;
    scan_options_default(&opts);
    opts.entropy_threshold = 7.5;

    FileScanResult res;
    assert(av_scan_file(&db, &opts, elf_path, &res) == 0);
    assert(res.format == BIN_FORMAT_ELF);
    assert(res.entropy > 7.9 && res.entropy <= 8.01);
    assert(res.verdict == SCAN_SUSPICIOUS);
    assert(strstr(res.signature_name, "Heuristic.Packed.ELF") != NULL);

    sigdb_free(&db);
    printf("  [PASS] test_entropy_heuristics_packed_elf (entropy=%.3f)\n", res.entropy);
}

static void test_recursive_walk_and_quarantine(void) {
    av_mkdir("build/test_sandbox/sub");
    av_mkdir("build/test_sandbox/quarantine");

    const char *infected = "build/test_sandbox/sub/infected_stub.bin";
    const uint8_t data[] = {0x00, 0x11, 0xDE, 0xAD, 0x99, 0x88, 0xBE, 0xEF, 0xCA, 0xFE, 0x22};
    write_bin_file(infected, data, sizeof(data));

    SignatureDb db;
    assert(sigdb_init(&db) == 0);
    assert(sigdb_load_file(&db, "signatures/default.db") >= 3);

    ScanOptions opts;
    scan_options_default(&opts);
    opts.quarantine_dir = "build/test_sandbox/quarantine";

    ScanSummary summary;
    assert(av_scan_path(&db, &opts, "build/test_sandbox/sub", NULL, NULL, &summary) == 0);
    assert(summary.files_scanned == 1u);
    assert(summary.files_infected == 1u);

    /* Original file should have been moved into quarantine */
    FILE *check = fopen(infected, "rb");
    assert(check == NULL);

    sigdb_free(&db);
    printf("  [PASS] test_recursive_walk_and_quarantine\n");
}

int main(void) {
    av_mkdir("build");
    av_mkdir("build/test_sandbox");

    printf("Running c-antivirus-engine unit & integration tests...\n");
    test_sha256_nist_vectors();
    test_iobuf_chunk_boundary_detection();
    test_sha256_hash_signature_and_clean_file();
    test_entropy_heuristics_packed_elf();
    test_recursive_walk_and_quarantine();
    printf("All c-antivirus-engine tests passed!\n");
    return 0;
}
