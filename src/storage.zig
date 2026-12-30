const std = @import("std");
const linux = std.os.linux;
const mem = std.mem;

const sys = @import("linux.zig");
const max_file = @import("crypto.zig").max_file;

fn stat(fd: i32) !linux.Statx {
    var info: linux.Statx = undefined;
    if (linux.statx(fd, "", linux.AT.EMPTY_PATH, .BASIC_STATS, &info) != 0 or
        !info.mask.TYPE or !info.mask.MODE or !info.mask.UID or !info.mask.SIZE) return error.StatFailed;
    return info;
}

pub fn readFile(allocator: mem.Allocator, dir: i32, name: [*:0]const u8, limit: usize, access: enum { private, public }) ![]u8 {
    const private = access == .private;
    const fd = try sys.open(dir, name, .{ .CLOEXEC = true, .NOFOLLOW = private, .NONBLOCK = true }, 0);
    defer sys.close(fd);

    const info = try stat(fd);
    if (info.mode & linux.S.IFMT != linux.S.IFREG) return error.UnsafePath;
    if (private and (info.uid != linux.getuid() or info.mode & 0o077 != 0)) return error.UnsafePermissions;
    if (info.size > limit) return error.TooLarge;

    const buf = try allocator.alloc(u8, info.size + 1);
    const bytes = try sys.read(fd, buf);
    if (bytes.len != info.size) return error.ReadFailed;
    return bytes;
}

pub fn xdg(init: std.process.Init, comptime kind: enum { config, data }) ![:0]const u8 {
    const allocator = init.arena.allocator();
    const env = init.environ_map;
    const suffix = if (kind == .config) "/opsec/config.json" else "/opsec";

    if (env.get(if (kind == .config) "XDG_CONFIG_HOME" else "XDG_DATA_HOME")) |base| {
        if (mem.startsWith(u8, base, "/")) return std.fmt.allocPrintSentinel(allocator, "{s}" ++ suffix, .{base}, 0);
    }

    const home = env.get("HOME") orelse return error.MissingHome;
    if (!mem.startsWith(u8, home, "/")) return error.UnsafePath;
    const fallback = if (kind == .config) "/.config" else "/.local/share";
    return std.fmt.allocPrintSentinel(allocator, "{s}" ++ fallback ++ suffix, .{home}, 0);
}

const dir_flags: linux.O = .{ .DIRECTORY = true, .NOFOLLOW = true, .CLOEXEC = true };

/// Walk from / without following symlinks. Keep the final directory descriptor
/// open across reads and replacement so writers can lock a stable inode.
pub fn directory(path: []const u8, mode: enum { existing, create }) !i32 {
    if (!mem.startsWith(u8, path, "/")) return error.UnsafePath;

    var dir = try sys.open(linux.AT.FDCWD, "/", dir_flags, 0);
    errdefer sys.close(dir);

    var parts = mem.tokenizeScalar(u8, path, '/');
    while (parts.next()) |part| {
        if (mem.eql(u8, part, "..")) return error.UnsafePath;

        var buf: [256]u8 = undefined;
        const name = try std.fmt.bufPrintSentinel(&buf, "{s}", .{part}, 0);
        const next = sys.open(dir, name, dir_flags, 0) catch |err| blk: {
            if (mode == .existing or err != error.FileNotFound) return err;

            switch (linux.errno(linux.mkdirat(dir, name, 0o700))) {
                .SUCCESS => if (linux.fsync(dir) != 0) return error.SyncFailed,
                .EXIST => {},
                else => return error.CreateDirectoryFailed,
            }
            break :blk try sys.open(dir, name, dir_flags, 0);
        };

        sys.close(dir);
        dir = next;
    }

    const info = try stat(dir);
    if (info.uid != linux.getuid() or info.mode & 0o077 != 0) return error.UnsafePermissions;
    return dir;
}

pub fn ensureAbsent(path: []const u8) !void {
    const dir = directory(path, .existing) catch |err| {
        if (err == error.FileNotFound) return;
        return err;
    };
    defer sys.close(dir);

    var info: linux.Statx = undefined;
    switch (linux.errno(linux.statx(dir, "vault", linux.AT.SYMLINK_NOFOLLOW, .BASIC_STATS, &info))) {
        .NOENT => return,
        .SUCCESS => return error.AlreadyExists,
        else => return error.StatFailed,
    }
}

pub fn lock(dir: i32) !void {
    if (linux.flock(dir, std.posix.LOCK.EX) != 0) return error.LockFailed;
}

pub fn load(allocator: mem.Allocator, dir: i32) ![]const u8 {
    return readFile(allocator, dir, "vault", max_file, .private);
}

pub fn save(dir: i32, io: std.Io, bytes: []const u8, mode: enum { create_only, replace }) !void {
    var random: [16]u8 = undefined;
    try io.randomSecure(&random);
    var buf: [48]u8 = undefined;
    const name = try std.fmt.bufPrintSentinel(&buf, ".vault-{x}", .{random}, 0);

    const fd = try sys.open(dir, name, .{
        .ACCMODE = .WRONLY,
        .CREAT = true,
        .EXCL = true,
        .NOFOLLOW = true,
        .CLOEXEC = true,
    }, 0o600);
    defer sys.close(fd);
    errdefer _ = linux.unlinkat(dir, name, 0);

    try sys.write(fd, bytes);
    if (linux.fsync(fd) != 0) return error.SyncFailed;

    switch (linux.errno(linux.renameat2(dir, name, dir, "vault", .{ .NOREPLACE = mode == .create_only }))) {
        .SUCCESS => {},
        .EXIST => return error.AlreadyExists,
        else => return error.RenameFailed,
    }

    if (linux.fsync(dir) != 0) return error.DirectorySyncFailed;
}
