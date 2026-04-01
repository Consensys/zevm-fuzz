# Makefile — AFL++ build and campaign orchestration for zevm-fuzz
#
# Prerequisites:
#   - AFL++ installed:
#       macOS:          make deps   (brew install afl++)
#       Ubuntu/Debian:  sudo apt install afl++
#       Fedora/RHEL:    sudo dnf install afl++
#       From source:    https://github.com/AFLplusplus/AFLplusplus
#   - Zig 0.15+ in PATH
#   - ZEVM crypto dependencies installed (run: make install-deps in ../zevm)
#
# Quick start:
#   make afl-lib    # build the Zig harness static library
#   make harness    # compile C shim + link with Zig library
#   make seeds      # generate seeds from spec test fixtures (optional)
#   make fuzz-tx    # start fuzzing full transaction pipeline

REPO_ROOT := $(abspath $(CURDIR))
ZEVM_ROOT := $(abspath $(CURDIR)/../zevm)

# Detect macOS vs Linux for library flags
UNAME_S := $(shell uname -s)

# afl-clang-lto requires a patched LLVM — not available in the macOS Homebrew bottle.
# Fall back to afl-clang-fast (PCguard instrumentation, nearly as effective).
# Override: AFL_CC=afl-clang-lto make harness
ifeq ($(UNAME_S),Darwin)
  AFL_CC  ?= afl-clang-fast
  AFL_CXX ?= afl-clang-fast++
else
  AFL_CC  ?= afl-clang-lto
  AFL_CXX ?= afl-clang-lto++
endif

ifeq ($(UNAME_S),Darwin)
  LIBCXX     := -lc++
  BREW_LIB   := $(shell brew --prefix 2>/dev/null)/lib
  EXTRA_LIBS := -L$(BREW_LIB)
  # Use absolute paths to static archives to avoid picking up dylibs.
  # The Zig-built libzevm-afl-fuzz.a embeds a relative rpath 'lib/' for mcl/blst;
  # specifying the .a directly overrides the dynamic linker's preference.
  STATIC_MCL  := $(BREW_LIB)/libmcl.a
  STATIC_BLST := $(BREW_LIB)/libblst.a
else
  LIBCXX      := -lstdc++
  # /usr/local/lib is not always in the default linker path on Linux
  EXTRA_LIBS  := -L/usr/local/lib
  STATIC_MCL  := /usr/local/lib/libmcl.a
  STATIC_BLST := /usr/local/lib/libblst.a
endif

# AFL++ env flags:
#   AFL_SKIP_CPUFREQ=1              suppress CPU frequency scaling warning
#   AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1  suppress core_pattern warning on Linux
AFL_ENV := AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1

# Zig output directory (inside this repo)
ZIG_OUT := $(REPO_ROOT)/zig-out

# AFL++ findings output
FINDINGS_DIR := $(REPO_ROOT)/findings

# Harness binary (placed at repo root for convenience)
HARNESS := $(REPO_ROOT)/zevm-fuzz

# Seed directories
SEEDS := $(REPO_ROOT)/src/afl/seeds
DICTS := $(REPO_ROOT)/src/afl/dictionaries

.PHONY: all deps deps-linux afl-lib harness seeds fuzz-tx fuzz-bytecode fuzz-precompile fuzz-deep convert clean help

all: harness

# ── Install AFL++ ─────────────────────────────────────────────────────────────
deps:
ifeq ($(UNAME_S),Darwin)
	@echo "==> Installing AFL++ via Homebrew (macOS)"
	brew install afl++
else
	@echo "==> On Linux, install AFL++ via your package manager:"
	@echo "    Ubuntu/Debian: sudo apt install afl++"
	@echo "    Fedora/RHEL:   sudo dnf install afl++"
	@echo "    Or build from source: https://github.com/AFLplusplus/AFLplusplus"
	@exit 1
endif

# ── Build Zig static library ──────────────────────────────────────────────────
afl-lib:
	@echo "==> Building Zig AFL++ harness library (ReleaseSafe)"
	cd $(REPO_ROOT) && zig build afl-lib -Doptimize=ReleaseSafe
	@echo "    Library: $(ZIG_OUT)/lib/libzevm-afl-fuzz.a"

# ── Build tools ───────────────────────────────────────────────────────────────
tools:
	cd $(REPO_ROOT) && zig build fuzz2spec gen-seeds

# ── Compile AFL++ instrumented harness binary ─────────────────────────────────
harness: afl-lib $(REPO_ROOT)/src/afl/shim.c
	@echo "==> Linking AFL++ harness binary"
	$(AFL_CC) -O2 \
		-o $(HARNESS) \
		$(REPO_ROOT)/src/afl/shim.c \
		-L$(ZIG_OUT)/lib -lzevm-afl-fuzz \
		-lsecp256k1 -lssl -lcrypto \
		$(STATIC_BLST) $(STATIC_MCL) \
		$(EXTRA_LIBS) \
		$(LIBCXX) -lm -lc
	@echo "    Harness: $(HARNESS)"

# ── Generate seed corpus ──────────────────────────────────────────────────────
seeds: tools
	@echo "==> Generating transaction seeds from spec test fixtures"
	@if [ -d "$(ZEVM_ROOT)/spec-tests/fixtures/state_tests" ]; then \
		$(ZIG_OUT)/bin/gen-seeds \
			$(ZEVM_ROOT)/spec-tests/fixtures/state_tests \
			$(SEEDS)/transaction && \
		echo "    Seeds written to src/afl/seeds/transaction/"; \
	else \
		echo "    WARNING: $(ZEVM_ROOT)/spec-tests/fixtures/state_tests not found, skipping"; \
		echo "    Run: git submodule update --init spec-tests in $(ZEVM_ROOT)"; \
	fi
	@echo "==> Creating minimal hand-crafted seeds"
	cd $(REPO_ROOT) && zig run src/afl/seeds/create_bytecode_seeds.zig
	cd $(REPO_ROOT) && zig run src/afl/seeds/create_deep_seeds.zig

# ── Run AFL++ fuzzing campaigns ───────────────────────────────────────────────

# Full transaction pipeline fuzzer
fuzz-tx: harness
	@mkdir -p $(FINDINGS_DIR)/transaction
	@echo "==> Starting transaction fuzzer (Ctrl-C to stop)"
	@echo "    Seeds:    src/afl/seeds/transaction/"
	@echo "    Findings: findings/transaction/"
	$(AFL_ENV) \
	afl-fuzz \
		-i $(SEEDS)/transaction \
		-o $(FINDINGS_DIR)/transaction \
		-x $(DICTS)/evm_opcodes.dict \
		-x $(DICTS)/evm_values.dict \
		-t 5000 \
		-- $(HARNESS) transaction

# Bytecode-focused fuzzer (faster iteration, opcode dictionary)
fuzz-bytecode: harness
	@mkdir -p $(FINDINGS_DIR)/bytecode
	@[ -f $(SEEDS)/bytecode/push_stop.bin ] || (cd $(REPO_ROOT) && zig run src/afl/seeds/create_bytecode_seeds.zig)
	@echo "==> Starting bytecode fuzzer (Ctrl-C to stop)"
	$(AFL_ENV) \
	afl-fuzz \
		-i $(SEEDS)/bytecode \
		-o $(FINDINGS_DIR)/bytecode \
		-x $(DICTS)/evm_opcodes.dict \
		-t 5000 \
		-- $(HARNESS) bytecode

# Precompile fuzzer (targets C library bindings)
fuzz-precompile: harness
	@mkdir -p $(FINDINGS_DIR)/precompile
	@[ -f $(SEEDS)/precompile/sha256_empty.bin ] || (cd $(REPO_ROOT) && zig run src/afl/seeds/create_bytecode_seeds.zig)
	@echo "==> Starting precompile fuzzer (Ctrl-C to stop)"
	$(AFL_ENV) \
	afl-fuzz \
		-i $(SEEDS)/precompile \
		-o $(FINDINGS_DIR)/precompile \
		-t 10000 \
		-- $(HARNESS) precompile

# Deep multi-type transaction fuzzer (all 5 tx types, real validation, multi-account state)
fuzz-deep: harness
	@mkdir -p $(FINDINGS_DIR)/deep
	@[ -f $(SEEDS)/deep/type0_legacy.bin ] || (cd $(REPO_ROOT) && zig run src/afl/seeds/create_deep_seeds.zig)
	@echo "==> Starting deep transaction fuzzer (Ctrl-C to stop)"
	@echo "    Covers: all tx types, basefee, access lists, EIP-7702, blobs, multi-account state"
	$(AFL_ENV) \
	afl-fuzz \
		-i $(SEEDS)/deep \
		-o $(FINDINGS_DIR)/deep \
		-x $(DICTS)/evm_opcodes.dict \
		-x $(DICTS)/evm_values.dict \
		-t 5000 \
		-- $(HARNESS) deep

# Multi-core transaction fuzzer (requires AFL++ parallel mode)
# Usage: make fuzz-tx-parallel CORES=4
CORES ?= $(shell nproc 2>/dev/null || sysctl -n hw.logicalcpu 2>/dev/null || echo 2)
fuzz-tx-parallel: harness
	@mkdir -p $(FINDINGS_DIR)/transaction
	@echo "==> Starting parallel transaction fuzzer on $(CORES) cores"
	AFL_SKIP_CPUFREQ=1 \
	afl-fuzz -M main \
		-i $(SEEDS)/transaction \
		-o $(FINDINGS_DIR)/transaction \
		-x $(DICTS)/evm_opcodes.dict \
		-t 5000 \
		-- $(HARNESS) transaction &
	@for i in $(shell seq 2 $(CORES)); do \
		AFL_SKIP_CPUFREQ=1 \
		afl-fuzz -S worker$$i \
			-i $(SEEDS)/transaction \
			-o $(FINDINGS_DIR)/transaction \
			-t 5000 \
			-- $(HARNESS) transaction & \
	done
	@wait

# ── Convert findings to spec test format ─────────────────────────────────────
convert: tools
	@echo "==> Converting crash findings to spec test JSON"
	@mkdir -p $(ZEVM_ROOT)/spec-tests/fuzz
	@CRASHES=0; \
	for crash_dir in $(FINDINGS_DIR)/*/crashes; do \
		harness=$$(basename $$(dirname $$crash_dir)); \
		for f in $$crash_dir/id:*; do \
			[ -f "$$f" ] || continue; \
			name="fuzz_$${harness}_$$(basename $$f)"; \
			out="$(ZEVM_ROOT)/spec-tests/fuzz/$${name}.json"; \
			echo "  Converting $$f -> $$out"; \
			$(ZIG_OUT)/bin/fuzz2spec "$$f" "$$harness" > "$$out" && CRASHES=$$((CRASHES+1)); \
		done; \
	done; \
	echo "==> Converted $$CRASHES crash files"

# ── Show AFL++ stats ───────────────────────────────────────────────────────────
stats:
	@for d in $(FINDINGS_DIR)/*/; do \
		[ -f "$$d/fuzzer_stats" ] && echo "=== $$(basename $$d) ===" && cat "$$d/fuzzer_stats"; \
	done

# ── Cleanup ───────────────────────────────────────────────────────────────────
clean:
	rm -f $(HARNESS)
	rm -rf $(REPO_ROOT)/zig-out
	rm -rf $(FINDINGS_DIR)

help:
	@echo "zevm-fuzz AFL++ fuzzing targets:"
	@echo "  make deps              Install AFL++ (macOS via Homebrew)"
	@echo "  make afl-lib           Build Zig AFL++ harness library"
	@echo "  make harness           Compile AFL++ instrumented binary"
	@echo "  make seeds             Generate seed corpus from spec tests"
	@echo "  make fuzz-tx           Fuzz full transaction pipeline"
	@echo "  make fuzz-bytecode     Fuzz bytecode interpreter"
	@echo "  make fuzz-precompile   Fuzz precompile inputs"
	@echo "  make fuzz-deep         Fuzz all tx types with real validation"
	@echo "  make convert           Convert crash findings to spec test JSON"
	@echo "  make stats             Show AFL++ campaign statistics"
	@echo "  make clean             Remove harness, zig-out, and findings"
