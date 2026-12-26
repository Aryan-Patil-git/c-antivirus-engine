# Low-Level C Antivirus Engine & Streaming I/O Buffer (`c-antivirus-engine`)

[![CI](https://github.com/Aryan-Patil-git/c-antivirus-engine/actions/workflows/ci.yml/badge.svg)](https://github.com/Aryan-Patil-git/c-antivirus-engine/actions/workflows/ci.yml)

A zero-dependency, pure-C systems antivirus engine combining both reference tutorials by **Dr. Jonas Birch (dr. JB)**:
- **Part 1 (`https://youtu.be/Y-deZnSwD1M`)**: *Project: Code an Anti-Virus Program in C* — recursive filesystem walker with higher-order callbacks, custom signature database (SHA-256 hash table + wildcard hex patterns), heuristics, and quarantine.
- **Part 2 (`https://youtu.be/ghFkIbhqrlM`)**: *Antivirus: Coding a Low-level IO Buffer in C* — custom raw file-descriptor (`open`/`read`/`close`) streaming I/O buffer (`IoBuffer`) with sliding-window overlap so multi-byte signatures straddling chunk boundaries are never missed.

## Architecture

```text
c-antivirus-engine/
├── src/
│   ├── iobuf/
│   │   ├── iobuf.h / iobuf.c        # Raw-FD streaming I/O buffer with sliding-window overlap
│   ├── crypto/
│   │   ├── sha256.h / sha256.c      # From-scratch RFC 6234 SHA-256 (zero external libs)
│   ├── db/
│   │   ├── sigdb.h / sigdb.c        # Open-addressing SHA-256 hash table + wildcard HEX matcher
│   ├── fs/
│   │   ├── walker.h / walker.c      # Cross-platform recursive directory walker (callbacks)
│   ├── scanner/
│   │   ├── heuristics.h / .c        # Shannon entropy & ELF/PE binary header analyzer
│   │   └── engine.h / engine.c      # Streaming scanner orchestrator & file quarantine
│   └── main.c                       # CLI entrypoint (`avscan`)
├── signatures/
│   └── default.db                   # SHA-256 & wildcard HEX signature database
├── tests/
│   └── test_antivirus.c             # Native C unit & integration tests
└── Makefile
```

## Quickstart

### Build & Run Tests (Windows MinGW / Linux / macOS)

```bash
gcc -std=c11 -Wall -Wextra -Werror -O2 -o build/avscan src/iobuf/iobuf.c src/crypto/sha256.c src/db/sigdb.c src/fs/walker.c src/scanner/heuristics.c src/scanner/engine.c src/main.c -lm
gcc -std=c11 -Wall -Wextra -Werror -O2 -o build/test_antivirus src/iobuf/iobuf.c src/crypto/sha256.c src/db/sigdb.c src/fs/walker.c src/scanner/heuristics.c src/scanner/engine.c tests/test_antivirus.c -lm
./build/test_antivirus
```

### CLI Examples

```bash
./build/avscan db-info signatures/default.db
./build/avscan hash README.md
./build/avscan scan ./src --db signatures/default.db --bufsize 4096
```

## Architecture Flow

```mermaid
flowchart LR
    FS["Recursive Directory Walker\n(walker.c)"] --> IO["Raw-FD Sliding-Window\nIoBuffer (iobuf.c)"]
    IO --> SHA["RFC 6234 SHA-256\n(sha256.c)"]
    IO --> HEX["Wildcard Hex Matcher\n(sigdb.c)"]
    IO --> HEUR["Shannon Entropy &\nELF/PE Heuristics"]
    SHA & HEX & HEUR --> ENG["Scanner Engine &\nQuarantine (engine.c)"]
```

## Reproducible Verification Output

Reproduce locally:
```bash
make all && make test
./build/avscan db-info signatures/default.db
./build/avscan scan ./src --db signatures/default.db --bufsize 4096
```

Observed output:
```text
Running c-antivirus-engine unit & integration tests...
  [PASS] test_sha256_nist_vectors
  [PASS] test_iobuf_chunk_boundary_detection (refills=8, offset=12)
  [PASS] test_sha256_hash_signature_and_clean_file
  [PASS] test_entropy_heuristics_packed_elf (entropy=8.000)
  [PASS] test_recursive_walk_and_quarantine
All c-antivirus-engine tests passed!

Signature DB: signatures/default.db
  SHA-256 hashes : 1
  Hex patterns   : 3 (max len=33 bytes)

=== Scan Summary ===
Files scanned : 13 (38251 bytes)
Clean         : 13
Infected      : 0
Suspicious    : 0
Skipped/Error : 0 / 0
```

## Known Limitations & Future Improvements

- **Educational signature set:** `signatures/default.db` ships with a minimal test/demo signature set (1 SHA-256 hash, 3 hex patterns) rather than a live malware feed.
- **Static scanning only:** Performs signature matching and Shannon entropy / ELF-PE header heuristics without behavioral sandboxing or archive unpacking.
- **Future work:** Add Aho-Corasick multi-pattern automaton for faster scanning on large signature databases, YARA rule subset support, and multi-threaded directory scanning.
