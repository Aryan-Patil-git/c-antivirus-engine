CC      ?= gcc
CFLAGS  ?= -std=c11 -Wall -Wextra -Werror -O2
LDFLAGS ?= -lm
BUILD   ?= build

CORE_SRCS := \
	src/iobuf/iobuf.c \
	src/crypto/sha256.c \
	src/db/sigdb.c \
	src/fs/walker.c \
	src/scanner/heuristics.c \
	src/scanner/engine.c

.PHONY: all test clean

all: $(BUILD)/avscan

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/avscan: $(CORE_SRCS) src/main.c | $(BUILD)
	$(CC) $(CFLAGS) -o $@ $(CORE_SRCS) src/main.c $(LDFLAGS)

$(BUILD)/test_antivirus: $(CORE_SRCS) tests/test_antivirus.c | $(BUILD)
	$(CC) $(CFLAGS) -o $@ $(CORE_SRCS) tests/test_antivirus.c $(LDFLAGS)

test: $(BUILD)/test_antivirus
	./$(BUILD)/test_antivirus

clean:
	rm -rf $(BUILD)
