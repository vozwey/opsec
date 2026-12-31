const std = @import("std");
const mem = std.mem;

pub const Profiles = std.json.ArrayHashMap(Profile);

pub fn generate(profiles: Profiles, allocator: mem.Allocator, io: std.Io, name: []const u8) ![]u8 {
    const fallback: Profile = .{
        .length = 32,
        .alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
    };

    const profile = profiles.map.get(name) orelse
        if (mem.eql(u8, name, "default")) fallback else return error.UnknownProfile;
    return profile.generate(allocator, io);
}

const Profile = struct {
    length: u32,
    alphabet: []const u8,

    fn generate(profile: Profile, allocator: mem.Allocator, io: std.Io) ![]u8 {
        if (profile.length == 0 or profile.length > 65536 or profile.alphabet.len == 0 or profile.alphabet.len > 4096)
            return error.InvalidProfile;

        const view = std.unicode.Utf8View.init(profile.alphabet) catch return error.InvalidProfile;
        var symbols: std.ArrayList([]const u8) = .empty;
        defer symbols.deinit(allocator);

        var it = view.iterator();
        while (it.nextCodepointSlice()) |symbol| {
            for (symbols.items) |existing| {
                if (mem.eql(u8, existing, symbol)) return error.DuplicateSymbol;
            }
            try symbols.append(allocator, symbol);
        }
        if (symbols.items.len < 2) return error.InvalidProfile;

        var seed: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed);
        try io.randomSecure(&seed);

        var csprng = std.Random.DefaultCsprng.init(seed);
        defer std.crypto.secureZero(u8, mem.asBytes(&csprng));
        const random = csprng.random();

        const out = try allocator.alloc(u8, 4 * profile.length);
        var pos: usize = 0;
        for (0..profile.length) |_| {
            const symbol = symbols.items[random.uintLessThan(usize, symbols.items.len)];
            @memcpy(out[pos..][0..symbol.len], symbol);
            pos += symbol.len;
        }

        return out[0..pos];
    }
};
