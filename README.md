# zevm-fuzz

Fuzzing infrastructure for [ZEVM](../zevm), the Zig EVM implementation. Currently implements coverage-guided fuzzing with AFL++; additional fuzzing back-ends will be added here over time.

## Motivation

The EVM interpreter processes arbitrary bytecode, making it a natural fuzzing target. Hand-written tests miss edge cases in opcode interactions, gas accounting, memory expansion, and precompile dispatch. Coverage-guided fuzzers find inputs that trigger crashes or undefined behavior automatically — and because harnesses are built with Zig's `ReleaseSafe` mode, integer overflows and out-of-bounds accesses produce SIGABRT rather than silent corruption, giving the fuzzer a clear crash signal.

## Structure

```
src/afl/            AFL++ persistent-mode harness
  shim.c            C wrapper providing AFL++ instrumentation and __AFL_LOOP
  harness/          Zig harness library (compiled to libzevm-afl-fuzz.a)
    entry.zig       Library root — re-exports all four harness entry points
    fuzz_bytecode.zig     Bytecode interpreter (fastest iteration)
    fuzz_transaction.zig  Full tx pipeline with validation disabled
    fuzz_precompile.zig   Precompile dispatch (blst, mcl, secp256k1, openssl)
    fuzz_deep.zig         All 5 tx types, real fee mechanics, access lists,
                          EIP-7702, EIP-4844, multi-account state
    input_decoder.zig     Binary fuzz input format shared by all harnesses
  tools/
    fuzz2spec.zig   Convert AFL++ crash/corpus files to spec-test JSON
    gen_seeds.zig   Convert existing spec-test fixtures to binary seed corpus
  seeds/            Hand-crafted binary seed corpus (25 files across 4 targets)
  dictionaries/     AFL++ opcode and EVM value token dictionaries
```

## Prerequisites

- Zig 0.15+
- AFL++: `brew install afl++` (macOS) or `apt install afl++` (Linux)
- ZEVM crypto dependencies (blst, mcl, secp256k1, openssl) — see [zevm/DEPENDENCIES.md](../zevm/DEPENDENCIES.md)

## Targeting a ZEVM version

By default `build.zig.zon` points to `../zevm` for development against a local branch.
To fuzz against a specific published release, replace the dependency with a URL reference:

```bash
# Fetch a release and let Zig record the hash automatically
zig fetch --save https://github.com/consensys/zevm/archive/refs/tags/v0.5.2-consensys.tar.gz
```

This updates `build.zig.zon` to something like:

```zig
.zevm = .{
    .url = "https://github.com/consensys/zevm/archive/refs/tags/v0.5.2-consensys.tar.gz",
    .hash = "zevm-0.5.2-consensys-...",
},
```

Switch back to a local path at any time by reverting to `.zevm = .{ .path = "../zevm" }`.

## Quick start

```bash
make harness          # build libzevm-afl-fuzz.a and link the instrumented binary
make fuzz-bytecode    # fastest — focuses mutations on raw EVM bytecode
make fuzz-tx          # full transaction pipeline
make fuzz-deep        # all tx types, basefee, EIP-7702, blobs, multi-account state
make fuzz-precompile  # crypto precompile inputs (blst, BN254, KZG, etc.)
```

Findings land in `findings/<target>/`. Stop with Ctrl-C at any time; AFL++ saves progress.

## Working with findings

```bash
# Convert all crash files to spec-test JSON in ../zevm/spec-tests/fuzz/
make convert

# Or convert a single file manually
zig-out/bin/fuzz2spec findings/bytecode/default/crashes/id:000000 bytecode

# Re-generate seeds from spec-test fixtures
make seeds
```

## Build targets

| Command | Output |
|---------|--------|
| `zig build afl-lib` | `zig-out/lib/libzevm-afl-fuzz.a` |
| `zig build fuzz2spec` | `zig-out/bin/fuzz2spec` |
| `zig build gen-seeds` | `zig-out/bin/gen-seeds` |
| `make harness` | `zevm-fuzz` (AFL++-instrumented binary) |
