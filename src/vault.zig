const std = @import("std");
const mem = std.mem;
const Allocator = mem.Allocator;
const testing = std.testing;

pub const max_payload = 64 * 1024 * 1024;
pub const max_value = 1024 * 1024;
const max_entries = 65536;

pub fn validateKey(key: []const u8) !void {
    if (key.len == 0 or key.len > 255) return error.InvalidKey;

    const view = std.unicode.Utf8View.init(key) catch return error.InvalidKey;
    var it = view.iterator();
    while (it.nextCodepoint()) |codepoint| {
        if (codepoint < 32 or (codepoint >= 127 and codepoint <= 159)) return error.InvalidKey;
    }
}

const Cursor = struct {
    rest: []const u8,

    fn length(cursor: *Cursor) !u32 {
        if (cursor.rest.len < 4) return error.InvalidPayload;
        const n = mem.readInt(u32, cursor.rest[0..4], .little);
        cursor.rest = cursor.rest[4..];
        return n;
    }

    fn take(cursor: *Cursor, n: usize) ![]const u8 {
        if (n > cursor.rest.len) return error.InvalidPayload;
        const result = cursor.rest[0..n];
        cursor.rest = cursor.rest[n..];
        return result;
    }
};

pub const Entry = struct { key: []const u8, value: []const u8 };

/// Borrow slices from decrypted payload and stdin. The caller wipes both
/// buffers after use. The index contains only pointers and lengths.
pub const Vault = struct {
    index: std.ArrayList(Entry) = .empty,

    pub fn parse(allocator: Allocator, bytes: []const u8) !Vault {
        if (bytes.len > max_payload) return error.TooLarge;

        var cursor: Cursor = .{ .rest = bytes };
        const count = try cursor.length();
        if (count > max_entries or count > cursor.rest.len / 9) return error.InvalidPayload;

        var vault: Vault = .{};
        errdefer vault.index.deinit(allocator);
        try vault.index.ensureTotalCapacityPrecise(allocator, count);

        var previous: []const u8 = "";
        for (0..count) |_| {
            const key_len = try cursor.length();
            const value_len = try cursor.length();
            if (value_len > max_value) return error.InvalidPayload;

            const key = try cursor.take(key_len);
            try validateKey(key);
            if (mem.order(u8, previous, key) != .lt) return error.InvalidPayload;

            vault.index.appendAssumeCapacity(.{ .key = key, .value = try cursor.take(value_len) });
            previous = key;
        }

        if (cursor.rest.len != 0) return error.InvalidPayload;
        return vault;
    }

    pub fn encode(vault: Vault, allocator: Allocator) ![]u8 {
        var size: usize = 4;
        for (vault.index.items) |entry| {
            size += 8 + entry.key.len + entry.value.len;
            if (size > max_payload) return error.TooLarge;
        }

        const out = try allocator.alloc(u8, size);
        mem.writeInt(u32, out[0..4], @intCast(vault.index.items.len), .little);

        var pos: usize = 4;
        for (vault.index.items) |entry| {
            mem.writeInt(u32, out[pos..][0..4], @intCast(entry.key.len), .little);
            mem.writeInt(u32, out[pos + 4 ..][0..4], @intCast(entry.value.len), .little);
            pos += 8;

            @memcpy(out[pos..][0..entry.key.len], entry.key);
            pos += entry.key.len;
            @memcpy(out[pos..][0..entry.value.len], entry.value);
            pos += entry.value.len;
        }

        return out;
    }

    fn position(vault: Vault, key: []const u8) usize {
        var lo: usize = 0;
        var hi = vault.index.items.len;

        while (lo < hi) {
            const mid = (lo + hi) / 2;
            if (mem.order(u8, vault.index.items[mid].key, key) == .lt) lo = mid + 1 else hi = mid;
        }
        return lo;
    }

    fn find(vault: Vault, key: []const u8) !usize {
        const i = vault.position(key);
        if (i == vault.index.items.len or !mem.eql(u8, vault.index.items[i].key, key)) return error.KeyNotFound;
        return i;
    }

    pub fn entries(vault: Vault) []const Entry {
        return vault.index.items;
    }

    pub fn get(vault: Vault, key: []const u8) ![]const u8 {
        const i = try vault.find(key);
        return vault.index.items[i].value;
    }

    pub fn set(vault: *Vault, key: []const u8, value: []const u8) !void {
        const i = try vault.find(key);
        if (value.len > max_value) return error.TooLarge;
        vault.index.items[i].value = value;
    }

    pub fn remove(vault: *Vault, key: []const u8) !void {
        const i = try vault.find(key);
        _ = vault.index.orderedRemove(i);
    }

    pub fn checkAdd(vault: Vault, key: []const u8) !usize {
        try validateKey(key);
        const i = vault.position(key);
        if (i < vault.index.items.len and mem.eql(u8, vault.index.items[i].key, key)) return error.KeyExists;
        if (vault.index.items.len >= max_entries) return error.TooLarge;
        return i;
    }

    pub fn add(vault: *Vault, allocator: Allocator, key: []const u8, value: []const u8) !void {
        const i = try vault.checkAdd(key);
        if (value.len > max_value) return error.TooLarge;
        try vault.index.insert(allocator, i, .{ .key = key, .value = value });
    }
};

test "sorted binary records, duplicate rejection and exact consumption" {
    const allocator = testing.allocator;
    var vault: Vault = .{};
    defer vault.index.deinit(allocator);

    try vault.add(allocator, "z", "");
    try vault.add(allocator, "a", "\x00\xff");
    try testing.expectError(error.KeyExists, vault.add(allocator, "a", "new"));
    try testing.expectError(error.InvalidKey, validateKey("a\n"));

    const bytes = try vault.encode(allocator);
    defer allocator.free(bytes);
    var copy = try Vault.parse(allocator, bytes);
    defer copy.index.deinit(allocator);
    try testing.expectEqualSlices(u8, "\x00\xff", copy.index.items[0].value);

    for (0..bytes.len) |i| try testing.expectError(error.InvalidPayload, Vault.parse(allocator, bytes[0..i]));
    bytes[bytes.len - 1] = 'a';
    try testing.expectError(error.InvalidPayload, Vault.parse(allocator, bytes));
}

test "set and remove require an existing key and preserve other entries" {
    const allocator = testing.allocator;
    var vault: Vault = .{};
    defer vault.index.deinit(allocator);

    try vault.add(allocator, "a", "first");
    try vault.add(allocator, "b", "second");
    try testing.expectError(error.KeyNotFound, vault.set("c", ""));
    try vault.set("a", "updated");

    const oversized = try allocator.alloc(u8, max_value + 1);
    defer allocator.free(oversized);
    try testing.expectError(error.TooLarge, vault.set("a", oversized));
    try testing.expectEqualStrings("updated", try vault.get("a"));

    try vault.remove("a");
    try testing.expectError(error.KeyNotFound, vault.get("a"));
    try testing.expectError(error.KeyNotFound, vault.remove("a"));
    try testing.expectEqualStrings("second", try vault.get("b"));
}
