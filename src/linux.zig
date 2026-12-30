const linux = @import("std").os.linux;

pub fn disableDumps() !void {
    if (linux.prctl(@backingInt(linux.PR.SET_DUMPABLE), 0, 0, 0, 0) != 0)
        return error.PrctlFailed;
}

pub fn close(fd: i32) void {
    _ = linux.close(fd);
}

pub fn open(dir: i32, name: [*:0]const u8, flags: linux.O, mode: linux.mode_t) !i32 {
    const rc = linux.openat(dir, name, flags, mode);
    return switch (linux.errno(rc)) {
        .SUCCESS => @intCast(rc),
        .NOENT => error.FileNotFound,
        .EXIST => error.AlreadyExists,
        .LOOP, .NOTDIR => error.UnsafePath,
        .ACCES, .PERM => error.AccessDenied,
        else => error.OpenFailed,
    };
}

pub fn write(fd: i32, bytes: []const u8) !void {
    var rest = bytes;

    while (rest.len > 0) {
        const n = linux.write(fd, rest.ptr, rest.len);
        if (linux.errno(n) == .INTR) continue;
        if (linux.errno(n) != .SUCCESS or n == 0) return error.WriteFailed;
        rest = rest[n..];
    }
}

/// Reserve one extra byte to distinguish an exact fit from overflow.
pub fn read(fd: i32, buf: []u8) ![]u8 {
    var pos: usize = 0;

    while (pos < buf.len) {
        const n = linux.read(fd, buf[pos..].ptr, buf.len - pos);
        if (linux.errno(n) == .INTR) continue;
        if (linux.errno(n) != .SUCCESS) return error.ReadFailed;
        if (n == 0) return buf[0..pos];
        pos += n;
    }

    return error.TooLarge;
}
