const std = @import("std");
const mem = std.mem;
const linux = std.os.linux;

const storage = @import("storage.zig");
const Kdf = @import("crypto.zig").Kdf;
const Profiles = @import("generator.zig").Profiles;

pub const Input = struct {
    trim_newline: bool = false,
    trim_spaces: bool = false,

    pub fn apply(in: Input, bytes: []const u8, allow_empty: bool) ![]const u8 {
        var result = bytes;
        if (in.trim_newline and mem.endsWith(u8, result, "\n")) {
            result = result[0 .. result.len - 1];
            if (mem.endsWith(u8, result, "\r")) result = result[0 .. result.len - 1];
        }

        if (in.trim_spaces) result = mem.trim(u8, result, " \t");
        if (result.len == 0 and !allow_empty) return error.EmptyValue;
        return result;
    }
};

// Keep strict top-level field names while decoding only the requested section.
const Unused = struct {
    pub fn jsonParse(_: mem.Allocator, source: anytype, _: std.json.ParseOptions) !Unused {
        try source.skipValue();
        return .{};
    }
};

const Section = enum { vault_dir, input, kdf, generator };

fn Settings(comptime section: Section) type {
    return struct {
        vault_dir: if (section == .vault_dir) []const u8 else Unused = if (section == .vault_dir) "" else .{},
        input: if (section == .input) Input else Unused = .{},
        kdf: if (section == .kdf) Kdf else Unused = .{},
        generator: if (section == .generator) Profiles else Unused = .{},
    };
}

pub fn validateDir(path: []const u8) !void {
    if (!mem.startsWith(u8, path, "/") or mem.indexOfScalar(u8, path, 0) != null)
        return error.InvalidVaultDir;
    var parts = mem.tokenizeScalar(u8, path, '/');
    while (parts.next()) |part| {
        if (mem.eql(u8, part, "..")) return error.InvalidVaultDir;
    }
}

pub fn vaultDir(init: std.process.Init) ![]const u8 {
    const path = try load(init, .vault_dir);
    if (path.len == 0) return error.MissingVaultDir;
    try validateDir(path);
    return path;
}

pub fn load(init: std.process.Init, comptime section: Section) !@FieldType(Settings(section), @tagName(section)) {
    const allocator = init.arena.allocator();
    const home = init.environ_map.get("HOME") orelse return error.MissingHome;
    if (!mem.startsWith(u8, home, "/")) return error.UnsafePath;
    const path = try std.fmt.allocPrintSentinel(allocator, "{s}/.config/opsec/config.json", .{home}, 0);
    const bytes = storage.readFile(allocator, linux.AT.FDCWD, path, 128 * 1024, .config) catch |err| switch (err) {
        error.FileNotFound => {
            // A dangling config.json link is a configuration error, not an absent file.
            var info: linux.Statx = undefined;
            if (linux.errno(linux.statx(linux.AT.FDCWD, path, linux.AT.SYMLINK_NOFOLLOW, .BASIC_STATS, &info)) == .NOENT)
                return @field(Settings(section){}, @tagName(section));
            return error.ConfigReadFailed;
        },
        error.UnsafeConfigPermissions => return err,
        else => return error.ConfigReadFailed,
    };

    const config = std.json.parseFromSliceLeaky(Settings(section), allocator, bytes, .{}) catch return error.InvalidConfig;
    if (section == .kdf) try config.kdf.validate();
    return @field(config, @tagName(section));
}

test "only trim a single line ending, then horizontal whitespace" {
    const both: Input = .{ .trim_newline = true, .trim_spaces = true };

    try std.testing.expectEqualStrings("a\n b", try both.apply(" \ta\n b \t\r\n", false));
    try std.testing.expectEqualStrings("a\n", try both.apply("a\n\n", false));
    try std.testing.expectEqualStrings("\xff\x00\n", try (Input{}).apply("\xff\x00\n", false));
}

test "empty values require explicit consent after trimming" {
    const both: Input = .{ .trim_newline = true, .trim_spaces = true };
    for ([_][]const u8{ "", "\n", " \t\r\n" }) |raw| {
        try std.testing.expectError(error.EmptyValue, both.apply(raw, false));
        try std.testing.expectEqualStrings("", try both.apply(raw, true));
    }
    try std.testing.expectEqualStrings("\x00", try both.apply("\x00", false));
}
