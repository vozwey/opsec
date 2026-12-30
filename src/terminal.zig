const std = @import("std");
const linux = std.os.linux;

const sys = @import("linux.zig");

pub const Password = struct {
    buf: [1026]u8 = undefined,
    len: usize = 0,

    pub fn bytes(password: *const Password) []const u8 {
        return password.buf[0..password.len];
    }

    pub fn wipe(password: *Password) void {
        std.crypto.secureZero(u8, &password.buf);
        password.len = 0;
    }

    pub fn ask(password: *Password, prompt: []const u8) !void {
        const fd = sys.open(linux.AT.FDCWD, "/dev/tty", .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0) catch return error.NoTerminal;
        defer sys.close(fd);

        password.len = (try hiddenLine(fd, prompt, &password.buf)).len;
        if (password.len == 0) return error.EmptyPassword;
    }

    pub fn create(password: *Password) !void {
        try password.ask("New recovery password: ");

        var other: Password = .{};
        defer other.wipe();
        try other.ask("Confirm recovery password: ");

        if (!std.crypto.timing_safe.eql([1026]u8, password.buf, other.buf) or password.len != other.len)
            return error.PasswordMismatch;
    }
};

pub fn interactive() bool {
    var term: linux.termios = undefined;
    return linux.tcgetattr(0, &term) == 0;
}

// A prompt is process-wide. On interruption restore terminal settings using
// only Linux syscalls, even if a signal arrives on an Argon2 worker.
var original: linux.termios = undefined;
var terminal: i32 = -1;

fn interrupt(sig: linux.SIG) callconv(.c) void {
    _ = linux.tcsetattr(terminal, .FLUSH, &original);
    linux.exit_group(@intCast(128 + @backingInt(sig)));
}

pub fn hiddenLine(fd: i32, prompt: []const u8, buffer: []u8) ![]u8 {
    if (linux.tcgetattr(fd, &original) != 0) return error.NoTerminal;
    terminal = fd;

    const signals = [_]linux.SIG{ .INT, .TERM, .HUP, .QUIT, .TSTP };
    var previous: [signals.len]linux.Sigaction = undefined;
    var installed: usize = 0;
    defer for (signals[0..installed], 0..) |sig, i| {
        _ = linux.sigaction(sig, &previous[i], null);
    };

    for (signals, 0..) |sig, i| {
        const action: linux.Sigaction = .{ .handler = .{ .handler = interrupt }, .flags = 0, .mask = @splat(0) };
        if (linux.sigaction(sig, &action, &previous[i]) != 0) return error.TerminalFailed;
        installed += 1;
    }

    var term = original;
    term.lflag.ECHO = false;
    term.lflag.ECHONL = false;
    term.lflag.ICANON = true;

    if (linux.tcsetattr(fd, .FLUSH, &term) != 0) return error.TerminalFailed;
    defer {
        _ = linux.tcsetattr(fd, .FLUSH, &original);
        sys.write(2, "\n") catch {};
    }

    try sys.write(2, prompt);

    // Keep comparisons independent of the number of characters entered.
    @memset(buffer, 0);
    const n = linux.read(fd, buffer.ptr, @min(4096, buffer.len));
    if (linux.errno(n) != .SUCCESS or n == 0) return error.Cancelled;
    if (n >= @min(4096, buffer.len) or buffer[n - 1] != '\n') return error.InvalidLine;
    return buffer[0 .. n - 1];
}
