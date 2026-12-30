const std = @import("std");

const sys = @import("linux.zig");
const commands = @import("commands.zig");
const Config = @import("config.zig").Config;
const vault = @import("vault.zig");

const Command = enum { init, add, set, get, del, ls, gen, passwd, recover, status };

const Cli = struct {
    command: Command,
    arg: []const u8 = "",

    fn parse(args: []const [:0]const u8) !Cli {
        if (args.len < 1 or args.len > 2) return error.Usage;

        const cmd = std.meta.stringToEnum(Command, args[0]) orelse return error.Usage;
        const arg = if (args.len == 2) args[1] else "";

        switch (cmd) {
            .add, .set, .get, .del => {
                if (args.len != 2) return error.Usage;
                try vault.validateKey(arg);
            },
            .gen => {},
            else => if (args.len != 1) return error.Usage,
        }

        return .{ .command = cmd, .arg = if (cmd == .gen and args.len == 1) "default" else arg };
    }
};

fn run(init: std.process.Init) !void {
    try sys.disableDumps();

    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const cli = try Cli.parse(args[1..]);
    if (cli.command == .status) return commands.status(init);

    const config = try Config.load(init);
    switch (cli.command) {
        .init => try commands.initialize(init, config.kdf),
        .gen => try commands.generate(init, config.generator, cli.arg),

        .get => try commands.read(init, cli.arg),
        .ls => try commands.read(init, null),

        .add => try commands.edit(init, .add, cli.arg, config.input),
        .set => try commands.edit(init, .set, cli.arg, config.input),
        .del => try commands.edit(init, .delete, cli.arg, config.input),

        .passwd => try commands.changeAccess(init, .{ .passwd = config.kdf }),
        .recover => try commands.changeAccess(init, .recover),
        .status => unreachable,
    }
}

pub fn main(init: std.process.Init) u8 {
    run(init) catch |err| {
        const message = switch (err) {
            error.Usage => "usage: opsec init | add/set/get/del KEY | ls | gen [PROFILE] | passwd | recover | status",
            error.InvalidKey => "expected 1–255 UTF-8 bytes without control characters",

            error.KeyNotFound => "key not found",
            error.KeyExists => "key already exists",
            error.AlreadyExists => "vault already exists",
            error.FileNotFound => "vault not found",
            error.AuthenticationFailed => "wrong password or damaged vault",
            error.InvalidVault, error.InvalidPayload => "invalid vault format",
            error.UnsupportedVersion => "unsupported vault version",

            error.NoTerminal => "a controlling terminal is required for password entry",
            error.EmptyPassword => "recovery password is empty",
            error.PasswordMismatch => "passwords do not match",
            error.InvalidLine => "incomplete or oversized terminal input",
            error.Cancelled => "input cancelled",

            error.TpmUnavailable => "cannot open /dev/tpmrm0",
            error.TpmAccessDenied => "access denied to /dev/tpmrm0",
            error.TpmRejected => "TPM rejected the operation",
            error.TpmResponse => "invalid response from TPM",
            error.TpmRead, error.TpmWrite => "cannot communicate with TPM",
            error.RecoveryRequired, error.InvalidBinding => "cannot verify binding, use opsec recover on a trusted TPM",

            error.InvalidConfig => "invalid opsec/config.json",
            error.InvalidKdf => "Argon2id parameters outside supported limits",
            error.UnknownProfile => "unknown generator profile",
            error.InvalidProfile => "invalid generator length or alphabet",
            error.DuplicateSymbol => "duplicate symbol in generator alphabet",

            error.UnsafePermissions => "expected private, user-owned vault directory (0700) and file (0600)",
            error.UnsafePath => "unsafe file or directory path",
            error.TooLarge => "input or file exceeds the size limit",
            error.LockFailed => "cannot lock vault directory",
            error.ReadFailed => "cannot read input or file",
            error.WriteFailed => "cannot write output or file",
            error.DirectorySyncFailed => "vault replaced but directory sync failed",

            else => @errorName(err),
        };

        std.debug.print("opsec: {s}\n", .{message});
        return 1;
    };

    return 0;
}

test {
    _ = @import("vault.zig");
    _ = @import("crypto.zig");
    _ = @import("config.zig");
    _ = @import("tpm.zig");
}
