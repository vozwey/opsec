// Test-only driver for hidden prompts. Arguments are disposable test data.

const std = @import("std");
const linux = std.os.linux;

const fs = @import("sys");

fn echo(fd: i32) !bool {
    var term: linux.termios = undefined;
    if (linux.tcgetattr(fd, &term) != 0) return error.Termios;
    return term.lflag.ECHO;
}

pub fn main(init: std.process.Init.Minimal) !void {
    const args = init.args.vector;
    if (args.len < 6) return error.Usage;
    const expected = try std.fmt.parseInt(u8, std.mem.span(args[1]), 10);

    const master = try fs.open(linux.AT.FDCWD, "/dev/ptmx", .{ .ACCMODE = .RDWR, .NOCTTY = true, .CLOEXEC = true }, 0);
    defer fs.close(master);
    var unlock: i32 = 0;
    if (linux.ioctl(master, linux.T.IOCSPTLCK, @intFromPtr(&unlock)) != 0) return error.Unlock;

    const flags: linux.O = .{ .ACCMODE = .RDWR, .NOCTTY = true, .CLOEXEC = true };
    const peer = linux.ioctl(master, linux.T.IOCGPTPEER, @as(u32, @bitCast(flags)));
    if (linux.errno(peer) != .SUCCESS) return error.Peer;
    const slave: i32 = @intCast(peer);
    defer fs.close(slave);

    // Arguments before "--" form the command, the rest answer its prompts.
    var argv: [4:null]?[*:0]const u8 = @splat(null);
    var count: usize = 0;
    for (args[2..]) |arg| {
        if (std.mem.eql(u8, std.mem.span(arg), "--")) break;
        if (count == argv.len) return error.Usage;
        argv[count] = arg;
        count += 1;
    } else return error.Usage;
    if (count < 2) return error.Usage;

    const pid = linux.fork();
    if (linux.errno(pid) != .SUCCESS) return error.Fork;
    if (pid == 0) {
        if (linux.errno(linux.setsid()) != .SUCCESS or linux.ioctl(slave, linux.T.IOCSCTTY, 0) != 0 or
            linux.dup2(slave, 2) != 2 or linux.dup2(slave, 0) != 0) linux.exit_group(126);
        _ = linux.execve(args[2], &argv, init.environ.block.slice.ptr);
        linux.exit_group(127);
    }

    var status: i32 = 0;
    var reaped = false;
    defer if (!reaped) {
        _ = linux.kill(@intCast(pid), .KILL);
        _ = linux.waitpid(@intCast(pid), &status, 0);
    };

    for (args[3 + count ..]) |answer| {
        var prompt: [512]u8 = undefined;
        var len: usize = 0;
        while (!std.mem.endsWith(u8, prompt[0..len], ": ")) {
            var fds = [_]linux.pollfd{.{ .fd = master, .events = linux.POLL.IN, .revents = 0 }};
            if (linux.poll(&fds, 1, 15000) != 1) {
                std.debug.print("Missing prompt: {s}\n", .{prompt[0..len]});
                return error.Timeout;
            }

            const n = linux.read(master, prompt[len..].ptr, prompt.len - len);
            if (n == 0 or n > prompt.len - len) return error.Prompt;
            len += n;
        }

        if (try echo(slave)) return error.EchoEnabled;
        if (expected == 130) {
            try fs.write(master, "\x03");
        } else {
            try fs.write(master, std.mem.span(answer));
            try fs.write(master, "\n");
        }
    }

    if (linux.waitpid(@intCast(pid), &status, 0) != pid) return error.Wait;
    reaped = true;

    if (!try echo(slave)) return error.EchoNotRestored;
    if (status != @as(i32, expected) << 8) {
        std.debug.print("{s}: unexpected wait status {d}\n", .{ args[3], status });
        return error.ExitStatus;
    }
}
