const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const target_info = target.result;
    const is_macos = target_info.os.tag == .macos;
    const is_windows = target_info.os.tag == .windows;

    // Crypto library options — forwarded to the zevm dependency so its precompile
    // modules are compiled with matching feature flags.
    const enable_blst = b.option(bool, "blst", "Enable blst library for BLS12-381 and KZG") orelse true;
    const enable_mcl = b.option(bool, "mcl", "Enable mcl library for BN254 operations") orelse true;
    const enable_secp256k1 = b.option(bool, "secp256k1", "Enable secp256k1 library for ECRECOVER") orelse true;
    const enable_openssl = b.option(bool, "openssl", "Enable OpenSSL library for P256Verify") orelse true;

    const default_include_path: []const u8 = if (is_windows)
        "C:/Program Files"
    else if (is_macos)
        "/opt/homebrew/include"
    else
        "/usr/local/include";

    const blst_include_path = b.option([]const u8, "blst-include", "Path to blst include directory") orelse default_include_path;
    const mcl_include_path = b.option([]const u8, "mcl-include", "Path to mcl include directory") orelse default_include_path;

    // ── ZEVM dependency ───────────────────────────────────────────────────────
    // The harness library is built with ReleaseSafe so Zig's bounds/overflow
    // safety checks are active during fuzzing — exactly what we want AFL++ to trip.
    const zevm_dep = b.dependency("zevm", .{
        .target = target,
        .optimize = std.builtin.OptimizeMode.ReleaseSafe,
        .blst = enable_blst,
        .mcl = enable_mcl,
        .secp256k1 = enable_secp256k1,
        .openssl = enable_openssl,
    });

    const primitives_mod  = zevm_dep.module("primitives");
    const bytecode_mod    = zevm_dep.module("bytecode");
    const state_mod       = zevm_dep.module("state");
    const database_mod    = zevm_dep.module("database");
    const context_mod     = zevm_dep.module("context");
    const precompile_mod  = zevm_dep.module("precompile");
    const handler_mod     = zevm_dep.module("handler");
    const zevm_alloc_mod  = zevm_dep.module("zevm_allocator");

    // The precompile_implementations module (native_impls.zig + wrappers) contains
    // @cImport calls for blst, mcl, secp256k1, and openssl.  Include paths must be
    // added directly to this module — they don't inherit from the root module's
    // include paths in Zig's build system.
    const native_impls_mod = zevm_dep.module("precompile_implementations");
    addCryptoIncludes(b, native_impls_mod, enable_blst, enable_mcl, blst_include_path, mcl_include_path, is_windows, is_macos);

    // ── Shared input decoder module ───────────────────────────────────────────
    // Used by both the harness library and the fuzz2spec / gen-seeds tools.
    const input_decoder_mod = b.addModule("input_decoder", .{
        .root_source_file = b.path("src/afl/harness/input_decoder.zig"),
        .target = target,
        .optimize = optimize,
    });
    input_decoder_mod.addImport("primitives", primitives_mod);

    // ── AFL++ static harness library ──────────────────────────────────────────
    // zig build afl-lib  →  zig-out/lib/libzevm-afl-fuzz.a
    //
    // Compiled with ReleaseSafe so integer overflow / bounds panics fire as
    // SIGABRT that AFL++ captures as crashes.  The Makefile's `harness` target
    // links this .a with afl-clang-fast and the crypto libraries.
    const afl_lib = b.addLibrary(.{
        .name = "zevm-afl-fuzz",
        .linkage = .static,
        .root_module = b.addModule("zevm-afl-fuzz-root", .{
            .root_source_file = b.path("src/afl/harness/entry.zig"),
            .target = target,
            .optimize = .ReleaseSafe,
        }),
    });
    afl_lib.root_module.addImport("primitives",    primitives_mod);
    afl_lib.root_module.addImport("bytecode",      bytecode_mod);
    afl_lib.root_module.addImport("state",         state_mod);
    afl_lib.root_module.addImport("database",      database_mod);
    afl_lib.root_module.addImport("context",       context_mod);
    afl_lib.root_module.addImport("precompile",    precompile_mod);
    afl_lib.root_module.addImport("handler",       handler_mod);
    afl_lib.root_module.addImport("zevm_allocator", zevm_alloc_mod);

    // Crypto include paths on the root module (belt-and-suspenders; the
    // critical paths are added to native_impls_mod above).
    addCryptoIncludes(b, afl_lib.root_module, enable_blst, enable_mcl, blst_include_path, mcl_include_path, is_windows, is_macos);

    b.installArtifact(afl_lib);
    const afl_lib_step = b.step("afl-lib", "Build AFL++ fuzzing harness static library (zig-out/lib/libzevm-afl-fuzz.a)");
    afl_lib_step.dependOn(&b.addInstallArtifact(afl_lib, .{}).step);

    // ── fuzz2spec ─────────────────────────────────────────────────────────────
    // zig build fuzz2spec  →  zig-out/bin/fuzz2spec
    // Converts binary AFL++ corpus/crash files back to spec-test JSON.
    const fuzz2spec_exe = b.addExecutable(.{
        .name = "fuzz2spec",
        .root_module = b.addModule("fuzz2spec-root", .{
            .root_source_file = b.path("src/afl/tools/fuzz2spec.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    fuzz2spec_exe.root_module.addImport("primitives",    primitives_mod);
    fuzz2spec_exe.root_module.addImport("input_decoder", input_decoder_mod);
    b.installArtifact(fuzz2spec_exe);
    const fuzz2spec_step = b.step("fuzz2spec", "Build fuzz-input-to-spec-test converter");
    fuzz2spec_step.dependOn(&b.addInstallArtifact(fuzz2spec_exe, .{}).step);

    // ── gen-seeds ─────────────────────────────────────────────────────────────
    // zig build gen-seeds  →  zig-out/bin/gen-seeds
    // Converts spec-test fixtures to binary seed corpus.
    const gen_seeds_exe = b.addExecutable(.{
        .name = "gen-seeds",
        .root_module = b.addModule("gen-seeds-root", .{
            .root_source_file = b.path("src/afl/tools/gen_seeds.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });
    gen_seeds_exe.root_module.addImport("primitives",    primitives_mod);
    gen_seeds_exe.root_module.addImport("input_decoder", input_decoder_mod);
    b.installArtifact(gen_seeds_exe);
    const gen_seeds_step = b.step("gen-seeds", "Build seed corpus generator from spec-test fixtures");
    gen_seeds_step.dependOn(&b.addInstallArtifact(gen_seeds_exe, .{}).step);
}

// addCryptoIncludes adds header search paths for blst and mcl to the given
// module.  secp256k1 and openssl headers live in the same prefix directory.
// Actual library linking is handled by the Makefile's afl-clang-fast step.
fn addCryptoIncludes(
    b: *std.Build,
    mod: *std.Build.Module,
    blst_enabled: bool,
    mcl_enabled: bool,
    blst_inc: []const u8,
    mcl_inc: []const u8,
    is_win: bool,
    is_macos: bool,
) void {
    _ = is_win;
    _ = is_macos;
    if (blst_enabled) {
        if (std.fs.path.isAbsolute(blst_inc)) {
            mod.addIncludePath(.{ .cwd_relative = blst_inc });
        } else {
            mod.addIncludePath(b.path(blst_inc));
        }
    }
    if (mcl_enabled) {
        if (std.fs.path.isAbsolute(mcl_inc)) {
            mod.addIncludePath(.{ .cwd_relative = mcl_inc });
        } else {
            mod.addIncludePath(b.path(mcl_inc));
        }
    }
}
