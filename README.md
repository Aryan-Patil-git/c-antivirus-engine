# Low-Level C Antivirus Engine & Streaming I/O Buffer (`c-antivirus-engine`)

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
