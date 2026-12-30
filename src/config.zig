const std = @import("std");
const mem = std.mem;

const storage = @import("storage.zig");
const Kdf = @import("crypto.zig").Kdf;

pub const Input = struct {
    trim_newline: bool = false,
    trim_spaces: bool = false,

    pub fn apply(in: Input, bytes: []const u8) []const u8 {
        var result = bytes;
        if (in.trim_newline and mem.endsWith(u8, result, "\n")) {
            result = result[0 .. result.len - 1];
            if (mem.endsWith(u8, result, "\r")) result = result[0 .. result.len - 1];
        }

        return if (in.trim_spaces) mem.trim(u8, result, " \t") else result;
    }
};

pub const Config = struct {
    input: Input = .{},
    kdf: Kdf = .{},
    generator: @import("generator.zig").Profiles = .{},

    pub fn load(init: std.process.Init) !Config {
        const path = try storage.xdg(init, .config);
        const allocator = init.arena.allocator();
        const bytes = storage.readFile(allocator, std.os.linux.AT.FDCWD, path, 128 * 1024, .public) catch |err| {
            if (err == error.FileNotFound) return .{};
            return err;
        };

        const config = std.json.parseFromSliceLeaky(Config, allocator, bytes, .{}) catch return error.InvalidConfig;
        try config.kdf.validate();
        return config;
    }
};

test "only trim a single line ending, then horizontal whitespace" {
    const both: Input = .{ .trim_newline = true, .trim_spaces = true };

    try std.testing.expectEqualStrings("a\n b", both.apply(" \ta\n b \t\r\n"));
    try std.testing.expectEqualStrings("a\n", both.apply("a\n\n"));
    try std.testing.expectEqualStrings("\xff\x00\n", (Input{}).apply("\xff\x00\n"));
}
