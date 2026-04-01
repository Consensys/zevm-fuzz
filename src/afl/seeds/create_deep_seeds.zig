// create_deep_seeds.zig — Hand-crafted seeds for the deep transaction fuzzer.
//
// Run once: zig run src/afl/seeds/create_deep_seeds.zig
//
// Produces one seed per transaction type (0-4) plus variant seeds that exercise
// specific features: basefee enforcement, access lists, multi-account state,
// EIP-4844 blob hashes, and EIP-7702 delegations.
//
// All seeds follow the 141-byte fixed-header binary format defined in
// fuzz/harness/input_decoder.zig (DeepTxInput).

const std = @import("std");

pub fn main() !void {
    std.fs.cwd().makeDir("src/afl/seeds/deep") catch |e| if (e != error.PathAlreadyExists) return e;

    // Common field values reused across seeds
    const spec_prague: u8 = 17;
    const spec_cancun: u8 = 16;
    const gas_limit: u64 = 1_000_000;
    const gas_price: u64 = 10; // gwei-scale
    const priority_fee: u64 = 2;
    const basefee: u64 = 8; // < gas_price so EIP-1559 effective price works
    const caller = [_]u8{0x10} ** 20;
    const to = [_]u8{0x20} ** 20;
    const coinbase = [_]u8{0xCA} ** 20;
    const extra_acct = [_]u8{0x30} ** 20;

    // Simple bytecode: PUSH1 0x42 STOP
    const bytecode_simple = [_]u8{ 0x60, 0x42, 0x00 };
    // Bytecode with storage: PUSH1 1, PUSH0, SSTORE, STOP
    const bytecode_sstore = [_]u8{ 0x60, 0x01, 0x5f, 0x55, 0x00 };
    // Bytecode that returns value: CALLVALUE PUSH0 MSTORE PUSH1 32 PUSH0 RETURN
    const bytecode_callvalue = [_]u8{ 0x34, 0x5f, 0x52, 0x60, 0x20, 0x5f, 0xf3 };

    // validation_flags: enforce basefee + nonce + balance (bits 0,1,2)
    const vflags_full: u8 = 0x07;
    // validation_flags: nothing enforced (all disabled)
    const vflags_none: u8 = 0x00;

    // ── Type 0 — Legacy, all validation on ──────────────────────────────────
    try writeDeepSeed("src/afl/seeds/deep/type0_legacy.bin", .{
        .spec_id = spec_prague,
        .tx_type = 0,
        .vflags = vflags_full,
        .gas_limit = gas_limit,
        .gas_price = gas_price,
        .priority_fee = 0,
        .basefee = basefee,
        .blob_excess_gas = 0,
        .coinbase = coinbase,
        .block_number = 1,
        .timestamp = 1,
        .caller = caller,
        .caller_balance_extra = 100_000,
        .caller_nonce = 0,
        .to = to,
        .value = 0,
        .is_create = false,
        .target_bytecode = &bytecode_simple,
    });

    // ── Type 0 — Legacy CREATE ───────────────────────────────────────────────
    try writeDeepSeed("src/afl/seeds/deep/type0_create.bin", .{
        .spec_id = spec_prague,
        .tx_type = 0,
        .vflags = vflags_full,
        .gas_limit = gas_limit,
        .gas_price = gas_price,
        .priority_fee = 0,
        .basefee = basefee,
        .blob_excess_gas = 0,
        .coinbase = coinbase,
        .block_number = 1,
        .timestamp = 1,
        .caller = caller,
        .caller_balance_extra = 100_000,
        .caller_nonce = 0,
        .to = to,
        .value = 0,
        .is_create = true,
        // init code: PUSH1 0 DUP1 RETURN (deploys empty contract)
        .target_bytecode = &[_]u8{ 0x60, 0x00, 0x80, 0xf3 },
    });

    // ── Type 1 — EIP-2930 with access list ──────────────────────────────────
    // One access list entry: the target address + one storage key
    var type1_buf: [141 + 21 + 32 + 2 + 3 + 2 + 3]u8 = undefined;
    @memset(&type1_buf, 0);
    writeFixedHeader(&type1_buf, .{
        .spec_id = spec_prague,
        .tx_type = 1,
        .vflags = vflags_full,
        .gas_limit = gas_limit,
        .gas_price = gas_price,
        .priority_fee = 0,
        .basefee = basefee,
        .blob_excess_gas = 0,
        .coinbase = coinbase,
        .block_number = 1,
        .timestamp = 1,
        .caller = caller,
        .caller_balance_extra = 100_000,
        .caller_nonce = 0,
        .to = to,
        .value = 0,
        .is_create = false,
        .num_extra_accounts = 0,
        .num_access_entries = 1,
        .num_blob_hashes = 0,
        .num_authorizations = 0,
    });
    var off: usize = 141;
    // access entry: to address + 1 key (slot 0)
    @memcpy(type1_buf[off .. off + 20], &to);
    off += 20;
    type1_buf[off] = 1;
    off += 1; // num_keys = 1
    @memset(type1_buf[off .. off + 32], 0);
    off += 32; // key = slot 0
    // calldata len = 0
    std.mem.writeInt(u16, type1_buf[off..][0..2], 0, .little);
    off += 2;
    // bytecode: PUSH1 0x42 STOP
    std.mem.writeInt(u16, type1_buf[off..][0..2], 3, .little);
    off += 2;
    @memcpy(type1_buf[off .. off + 3], &bytecode_simple);
    try writeFile("src/afl/seeds/deep/type1_access_list.bin", type1_buf[0 .. off + 3]);

    // ── Type 2 — EIP-1559 ───────────────────────────────────────────────────
    try writeDeepSeed("src/afl/seeds/deep/type2_eip1559.bin", .{
        .spec_id = spec_prague,
        .tx_type = 2,
        .vflags = vflags_full,
        .gas_limit = gas_limit,
        .gas_price = gas_price, // max_fee_per_gas
        .priority_fee = priority_fee,
        .basefee = basefee,
        .blob_excess_gas = 0,
        .coinbase = coinbase,
        .block_number = 1,
        .timestamp = 1,
        .caller = caller,
        .caller_balance_extra = 100_000,
        .caller_nonce = 0,
        .to = to,
        .value = 100,
        .is_create = false,
        .target_bytecode = &bytecode_callvalue,
    });

    // ── Type 3 — EIP-4844 blob transaction ──────────────────────────────────
    // One blob hash; blob_excess_gas drives the blob base fee.
    var blob_hash: [32]u8 = [_]u8{0xAB} ** 32;
    blob_hash[0] = 0x01; // KZG versioned hash
    var type3_buf: [141 + 32 + 2 + 3 + 2]u8 = undefined;
    @memset(&type3_buf, 0);
    writeFixedHeader(&type3_buf, .{
        .spec_id = spec_cancun,
        .tx_type = 3,
        .vflags = vflags_none,
        .gas_limit = gas_limit,
        .gas_price = gas_price,
        .priority_fee = priority_fee,
        .basefee = basefee,
        .blob_excess_gas = 131072, // ~1 blob worth
        .coinbase = coinbase,
        .block_number = 1,
        .timestamp = 1,
        .caller = caller,
        .caller_balance_extra = 1_000_000,
        .caller_nonce = 0,
        .to = to,
        .value = 0,
        .is_create = false,
        .num_extra_accounts = 0,
        .num_access_entries = 0,
        .num_blob_hashes = 1,
        .num_authorizations = 0,
    });
    off = 141;
    @memcpy(type3_buf[off .. off + 32], &blob_hash);
    off += 32;
    std.mem.writeInt(u16, type3_buf[off..][0..2], 0, .little);
    off += 2; // calldata
    std.mem.writeInt(u16, type3_buf[off..][0..2], 3, .little);
    off += 2; // bytecode
    @memcpy(type3_buf[off .. off + 3], &bytecode_simple);
    try writeFile("src/afl/seeds/deep/type3_blob.bin", type3_buf[0 .. off + 3]);

    // ── Type 4 — EIP-7702, authority delegates to contract ──────────────────
    // authorization: authority=0x40*20, delegate=target(0x20*20), nonce=0, chain_id=1
    const authority = [_]u8{0x40} ** 20;
    // auth = authority(20)+delegate(20)+nonce(8)+chain_id(8) = 56; calldata(2)+bytecode(2+7)=11
    var type4_buf: [141 + 56 + 11]u8 = undefined;
    @memset(&type4_buf, 0);
    writeFixedHeader(&type4_buf, .{
        .spec_id = spec_prague,
        .tx_type = 4,
        .vflags = vflags_none,
        .gas_limit = gas_limit,
        .gas_price = gas_price,
        .priority_fee = priority_fee,
        .basefee = basefee,
        .blob_excess_gas = 0,
        .coinbase = coinbase,
        .block_number = 1,
        .timestamp = 1,
        .caller = caller,
        .caller_balance_extra = 100_000,
        .caller_nonce = 0,
        .to = to,
        .value = 0,
        .is_create = false,
        .num_extra_accounts = 0,
        .num_access_entries = 0,
        .num_blob_hashes = 0,
        .num_authorizations = 1,
    });
    off = 141;
    // authorization entry: authority + delegate + nonce(8) + chain_id(8)
    @memcpy(type4_buf[off .. off + 20], &authority);
    off += 20;
    @memcpy(type4_buf[off .. off + 20], &to);
    off += 20;
    std.mem.writeInt(u64, type4_buf[off..][0..8], 0, .little);
    off += 8; // nonce
    std.mem.writeInt(u64, type4_buf[off..][0..8], 1, .little);
    off += 8; // chain_id=1
    std.mem.writeInt(u16, type4_buf[off..][0..2], 0, .little);
    off += 2; // calldata
    std.mem.writeInt(u16, type4_buf[off..][0..2], 7, .little);
    off += 2; // bytecode
    @memcpy(type4_buf[off .. off + 7], &bytecode_callvalue);
    try writeFile("src/afl/seeds/deep/type4_eip7702.bin", type4_buf[0 .. off + 7]);

    // ── Type 2 — multi-account state, value transfer, SSTORE ────────────────
    // extra_account = 0x30*20 with sstore bytecode + one storage slot pre-seeded
    var storage_key: [32]u8 = [_]u8{0} ** 32;
    var storage_val: [32]u8 = [_]u8{0} ** 32;
    storage_val[31] = 0x42; // value = 66
    const extra_bytecode = bytecode_sstore;
    const extra_code_len: u16 = extra_bytecode.len;
    // account section: address(20)+balance(8)+nonce(1)+code_len(2)+code+num_storage(1)+slot(64)
    const acct_section_len: usize = 20 + 8 + 1 + 2 + extra_bytecode.len + 1 + 64;
    var multi_buf: [141 + 300 + 2 + 3 + 2 + 3]u8 = undefined;
    @memset(&multi_buf, 0);
    writeFixedHeader(&multi_buf, .{
        .spec_id = spec_prague,
        .tx_type = 2,
        .vflags = vflags_full,
        .gas_limit = gas_limit,
        .gas_price = gas_price,
        .priority_fee = priority_fee,
        .basefee = basefee,
        .blob_excess_gas = 0,
        .coinbase = coinbase,
        .block_number = 1,
        .timestamp = 1,
        .caller = caller,
        .caller_balance_extra = 500_000,
        .caller_nonce = 0,
        .to = to,
        .value = 1000,
        .is_create = false,
        .num_extra_accounts = 1,
        .num_access_entries = 0,
        .num_blob_hashes = 0,
        .num_authorizations = 0,
    });
    off = 141;
    // extra account
    @memcpy(multi_buf[off .. off + 20], &extra_acct);
    off += 20;
    std.mem.writeInt(u64, multi_buf[off..][0..8], 999_999, .little);
    off += 8;
    multi_buf[off] = 0;
    off += 1; // nonce
    std.mem.writeInt(u16, multi_buf[off..][0..2], extra_code_len, .little);
    off += 2;
    @memcpy(multi_buf[off .. off + extra_bytecode.len], &extra_bytecode);
    off += extra_bytecode.len;
    multi_buf[off] = 1;
    off += 1; // num_storage = 1
    @memcpy(multi_buf[off .. off + 32], &storage_key);
    off += 32;
    @memcpy(multi_buf[off .. off + 32], &storage_val);
    off += 32;
    // calldata len = 0
    std.mem.writeInt(u16, multi_buf[off..][0..2], 0, .little);
    off += 2;
    // target bytecode
    std.mem.writeInt(u16, multi_buf[off..][0..2], 3, .little);
    off += 2;
    @memcpy(multi_buf[off .. off + 3], &bytecode_simple);
    _ = acct_section_len; // suppress unused warning
    try writeFile("src/afl/seeds/deep/type2_multi_account.bin", multi_buf[0 .. off + 3]);

    std.debug.print("Deep seed files created successfully.\n", .{});
}

// ── Helpers ───────────────────────────────────────────────────────────────────

const SeedParams = struct {
    spec_id: u8,
    tx_type: u8,
    vflags: u8,
    gas_limit: u64,
    gas_price: u64,
    priority_fee: u64,
    basefee: u64,
    blob_excess_gas: u64,
    coinbase: [20]u8,
    block_number: u64,
    timestamp: u64,
    caller: [20]u8,
    caller_balance_extra: u64,
    caller_nonce: u8,
    to: [20]u8,
    value: u64,
    is_create: bool,
    target_bytecode: []const u8,
};

fn writeDeepSeed(path: []const u8, p: SeedParams) !void {
    const bytecode_len: u16 = @intCast(@min(p.target_bytecode.len, 24576));
    const total = 141 + 2 + p.target_bytecode.len + 2;
    var buf = try std.heap.page_allocator.alloc(u8, total);
    defer std.heap.page_allocator.free(buf);
    @memset(buf, 0);

    writeFixedHeader(buf, .{
        .spec_id = p.spec_id,
        .tx_type = p.tx_type,
        .vflags = p.vflags,
        .gas_limit = p.gas_limit,
        .gas_price = p.gas_price,
        .priority_fee = p.priority_fee,
        .basefee = p.basefee,
        .blob_excess_gas = p.blob_excess_gas,
        .coinbase = p.coinbase,
        .block_number = p.block_number,
        .timestamp = p.timestamp,
        .caller = p.caller,
        .caller_balance_extra = p.caller_balance_extra,
        .caller_nonce = p.caller_nonce,
        .to = p.to,
        .value = p.value,
        .is_create = p.is_create,
        .num_extra_accounts = 0,
        .num_access_entries = 0,
        .num_blob_hashes = 0,
        .num_authorizations = 0,
    });
    // calldata len = 0
    std.mem.writeInt(u16, buf[141..][0..2], 0, .little);
    // bytecode len + data
    std.mem.writeInt(u16, buf[143..][0..2], bytecode_len, .little);
    @memcpy(buf[145 .. 145 + p.target_bytecode.len], p.target_bytecode);

    try writeFile(path, buf[0 .. 145 + p.target_bytecode.len]);
}

const HeaderParams = struct {
    spec_id: u8,
    tx_type: u8,
    vflags: u8,
    gas_limit: u64,
    gas_price: u64,
    priority_fee: u64,
    basefee: u64,
    blob_excess_gas: u64,
    coinbase: [20]u8,
    block_number: u64,
    timestamp: u64,
    caller: [20]u8,
    caller_balance_extra: u64,
    caller_nonce: u8,
    to: [20]u8,
    value: u64,
    is_create: bool,
    num_extra_accounts: u8,
    num_access_entries: u8,
    num_blob_hashes: u8,
    num_authorizations: u8,
};

fn writeFixedHeader(buf: []u8, p: HeaderParams) void {
    buf[0] = p.spec_id;
    buf[1] = p.tx_type;
    buf[2] = p.vflags;
    std.mem.writeInt(u64, buf[3..11], p.gas_limit, .little);
    std.mem.writeInt(u64, buf[11..19], p.gas_price, .little);
    std.mem.writeInt(u64, buf[19..27], p.priority_fee, .little);
    std.mem.writeInt(u64, buf[27..35], p.basefee, .little);
    std.mem.writeInt(u64, buf[35..43], p.blob_excess_gas, .little);
    @memcpy(buf[43..63], &p.coinbase);
    std.mem.writeInt(u64, buf[63..71], p.block_number, .little);
    std.mem.writeInt(u64, buf[71..79], p.timestamp, .little);
    @memcpy(buf[79..99], &p.caller);
    std.mem.writeInt(u64, buf[99..107], p.caller_balance_extra, .little);
    buf[107] = p.caller_nonce;
    @memcpy(buf[108..128], &p.to);
    std.mem.writeInt(u64, buf[128..136], p.value, .little);
    buf[136] = if (p.is_create) 0x01 else 0x00;
    buf[137] = p.num_extra_accounts;
    buf[138] = p.num_access_entries;
    buf[139] = p.num_blob_hashes;
    buf[140] = p.num_authorizations;
}

fn writeFile(path: []const u8, data: []const u8) !void {
    const f = try std.fs.cwd().createFile(path, .{});
    defer f.close();
    try f.writeAll(data);
}
