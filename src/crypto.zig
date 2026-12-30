const std = @import("std");
const mem = std.mem;
const Aead = std.crypto.aead.chacha_poly.XChaCha20Poly1305;
const argon = std.crypto.pwhash.argon2;

const max_payload = @import("vault.zig").max_payload;

pub const Key = [32]u8;

const magic = "OPSEC";
const version = 1;
const wrap_len = 122;
pub const max_binding = 2048;
const fixed_len = wrap_len + 2 + Aead.nonce_length;
pub const max_file = fixed_len + max_binding + max_payload + Aead.tag_length;

pub const Kdf = struct {
    memory: u32 = 524288,
    iterations: u32 = 5,
    parallelism: u32 = 4,

    pub fn validate(params: Kdf) !void {
        if (params.memory < 19456 or params.memory > 1048576 or
            params.iterations < 2 or params.iterations > 10 or
            params.parallelism < 1 or params.parallelism > 8) return error.InvalidKdf;
    }

    fn derive(params: Kdf, io: std.Io, password: []const u8, salt: []const u8, out: *Key) !void {
        try params.validate();
        if (password.len == 0) return error.EmptyPassword;

        const options: argon.Params = .{ .m = params.memory, .t = params.iterations, .p = @intCast(params.parallelism) };
        try argon.kdf(std.heap.page_allocator, out, password, salt, options, .argon2id, io);
    }
};

/// The password slot survives ordinary updates. Its own AAD covers every
/// parameter used to interpret it. The payload additionally binds the slot,
/// optional TPM blob and fresh payload nonce together.
pub const Header = struct {
    slot: [wrap_len]u8 = undefined,
    binding: []const u8 = "",

    pub fn params(header: *const Header) Kdf {
        return .{
            .memory = mem.readInt(u32, header.slot[6..10], .little),
            .iterations = mem.readInt(u32, header.slot[10..14], .little),
            .parallelism = mem.readInt(u32, header.slot[14..18], .little),
        };
    }

    pub fn wrap(header: *Header, io: std.Io, kdf: Kdf, password: []const u8, key: *const Key) !void {
        @memcpy(header.slot[0..5], magic);
        header.slot[5] = version;
        mem.writeInt(u32, header.slot[6..10], kdf.memory, .little);
        mem.writeInt(u32, header.slot[10..14], kdf.iterations, .little);
        mem.writeInt(u32, header.slot[14..18], kdf.parallelism, .little);
        try io.randomSecure(header.slot[18..74]);

        var kek: Key = undefined;
        defer std.crypto.secureZero(u8, &kek);
        try kdf.derive(io, password, header.slot[18..50], &kek);
        Aead.encrypt(header.slot[74..106], header.slot[106..122], key, header.slot[0..74], header.slot[50..74].*, kek);
    }

    pub fn unwrap(header: *const Header, io: std.Io, password: []const u8, key: *Key) !void {
        var kek: Key = undefined;
        defer std.crypto.secureZero(u8, &kek);
        try header.params().derive(io, password, header.slot[18..50], &kek);
        try Aead.decrypt(key, header.slot[74..106], header.slot[106..122].*, header.slot[0..74], header.slot[50..74].*, kek);
    }

    pub fn seal(header: *const Header, allocator: mem.Allocator, io: std.Io, key: *const Key, plaintext: []const u8) ![]u8 {
        if (header.binding.len > max_binding or plaintext.len > max_payload) return error.TooLarge;

        const offset = fixed_len + header.binding.len;
        const end = offset + plaintext.len;
        const out = try allocator.alloc(u8, end + 16);
        errdefer allocator.free(out);

        @memcpy(out[0..wrap_len], &header.slot);
        mem.writeInt(u16, out[wrap_len..][0..2], @intCast(header.binding.len), .little);
        @memcpy(out[wrap_len + 2 ..][0..header.binding.len], header.binding);

        const nonce = out[offset - 24 ..][0..24];
        try io.randomSecure(nonce);
        Aead.encrypt(out[offset..end], out[end..][0..16], plaintext, out[0..offset], nonce.*, key.*);
        return out;
    }
};

pub const Envelope = struct {
    header: Header,
    aad: []const u8,
    ciphertext: []const u8,
    tag: [16]u8,

    pub fn parse(bytes: []const u8) !Envelope {
        if (bytes.len < 6 or !mem.eql(u8, bytes[0..5], magic)) return error.InvalidVault;
        if (bytes[5] != version) return error.UnsupportedVersion;
        if (bytes.len < fixed_len + 16 + 4 or bytes.len > max_file) return error.InvalidVault;

        const binding_len: usize = mem.readInt(u16, bytes[wrap_len..][0..2], .little);
        const offset = fixed_len + binding_len;
        const end = bytes.len - 16;
        if (binding_len > max_binding or end < offset + 4 or end - offset > max_payload) return error.InvalidVault;

        const header: Header = .{
            .slot = bytes[0..wrap_len].*,
            .binding = bytes[wrap_len + 2 ..][0..binding_len],
        };
        try header.params().validate();

        return .{
            .header = header,
            .aad = bytes[0..offset],
            .ciphertext = bytes[offset..end],
            .tag = bytes[end..][0..16].*,
        };
    }

    pub fn open(envelope: Envelope, key: *const Key, out: []u8) !void {
        const nonce = envelope.aad[envelope.aad.len - 24 ..][0..24].*;
        try Aead.decrypt(out, envelope.ciphertext, envelope.tag, envelope.aad, nonce, key.*);
    }
};

test "authenticate every header and payload byte, reject truncation before KDF" {
    const t = std.testing;
    const key: Key = @splat(1);
    var header: Header = .{ .binding = "test" };
    try header.wrap(t.io, .{ .memory = 19456, .iterations = 2, .parallelism = 1 }, "secret", &key);

    var recovered: Key = undefined;
    try header.unwrap(t.io, "secret", &recovered);
    try t.expectEqualSlices(u8, &key, &recovered);
    try t.expectError(error.AuthenticationFailed, header.unwrap(t.io, "wrong", &recovered));

    const msg = "payload";
    const bytes = try header.seal(t.allocator, t.io, &key, msg);
    defer t.allocator.free(bytes);
    var out: [msg.len]u8 = undefined;
    try (try Envelope.parse(bytes)).open(&key, &out);
    try t.expectEqualSlices(u8, msg, &out);

    for (bytes) |*b| {
        b.* ^= 1;
        defer b.* ^= 1;
        const envelope = Envelope.parse(bytes) catch continue;
        var buf: [64]u8 = undefined;
        try t.expectError(error.AuthenticationFailed, envelope.open(&key, buf[0..envelope.ciphertext.len]));
    }

    for (0..bytes.len) |i| {
        const envelope = Envelope.parse(bytes[0..i]) catch continue;
        try t.expectError(error.AuthenticationFailed, envelope.open(&key, out[0..envelope.ciphertext.len]));
    }
}

// Independent fixture from OpenSSL ARGON2ID and libsodium XChaCha20-Poly1305.
// Salt "0123456789" repeated to 32 bytes, nonces 0..23 and 24..47, key 0..31.
test "v1 interoperability fixture" {
    const t = std.testing;
    const envelope = try Envelope.parse(@embedFile("vault-v1"));

    var key: Key = undefined;
    try envelope.header.unwrap(t.io, "secret", &key);
    for (key, 0..) |b, i| try t.expectEqual(i, b);

    var plain: [15]u8 = undefined;
    try envelope.open(&key, &plain);

    var vault = try @import("vault.zig").Vault.parse(t.allocator, &plain);
    defer vault.index.deinit(t.allocator);
    try t.expectEqualSlices(u8, "\x00\xff", try vault.get("x"));
}
