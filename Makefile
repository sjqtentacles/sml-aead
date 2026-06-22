# sml-aead build
#
#   make            build the test binary with MLton (default)
#   make test       build + run tests under MLton
#   make test-poly  run tests under Poly/ML (use-and-run; no link step)
#   make all-tests  run the suite under both compilers
#   make example    build + run the demo
#   make clean      remove build artifacts
#
# Layout B (dependent): own sources live in src/; sml-chacha20 (ChaCha20 /
# Poly1305 / ChaCha20Poly1305) and sml-aes (AesBlock / AesGcm) are vendored
# under lib/ and loaded first, then the Aead facade.

MLTON      ?= mlton
POLY       ?= poly
BIN        := bin
CHACHADIR  := lib/github.com/sjqtentacles/sml-chacha20
AESDIR     := lib/github.com/sjqtentacles/sml-aes
TEST_MLB   := test/test.mlb
SRCS       := $(wildcard $(CHACHADIR)/* $(AESDIR)/* src/* test/*.sml) $(TEST_MLB)

.PHONY: all test poly test-poly all-tests example clean

all: $(BIN)/test-mlton

example: $(BIN)/demo
	./$(BIN)/demo

$(BIN)/demo: $(SRCS) examples/demo.sml examples/sources.mlb | $(BIN)
	$(MLTON) -output $@ examples/sources.mlb

$(BIN)/test-mlton: $(SRCS) | $(BIN)
	$(MLTON) -output $@ $(TEST_MLB)

test: $(BIN)/test-mlton
	$(BIN)/test-mlton

# Poly/ML has no native .mlb support; the suite runs at top level and exits on
# its own. Load the vendored primitive sources (in dependency order), then the
# aead facade, then the test driver.
poly test-poly:
	printf 'use "$(CHACHADIR)/chacha20.sig";\nuse "$(CHACHADIR)/chacha20.sml";\nuse "$(AESDIR)/aes.sig";\nuse "$(AESDIR)/aes.sml";\nuse "src/aead.sig";\nuse "src/aead.sml";\nuse "test/harness.sml";\nuse "test/support.sml";\nuse "test/test_vectors.sml";\nuse "test/test_facade.sml";\nuse "test/entry.sml";\nuse "test/main.sml";\n' | $(POLY) -q --error-exit

all-tests: test test-poly

$(BIN):
	mkdir -p $(BIN)

clean:
	rm -f $(BIN)/test-mlton $(BIN)/demo
