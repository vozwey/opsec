const std = @import("std");

const sys = @import("linux.zig");
const commands = @import("commands.zig");
const config = @import("config.zig");
const vault = @import("vault.zig");

const help =
    \\Usage: opsec COMMAND [ARGUMENTS]
    \\Store secrets in an encrypted vault bound to a TPM 2.0 device.
    \\
    \\Vault management:
    \\  init DIR                 Create DIR/vault and set a recovery password
    \\  status                   Show vault binding and TPM availability
    \\  passwd                   Change the recovery password
    \\  recover                  Bind the vault to this TPM using the password
    \\
    \\Secrets:
    \\  add [--allow-empty] KEY  Read a new value from standard input
    \\  set [--allow-empty] KEY  Replace a value from standard input
    \\  get KEY                  Write the exact value to standard output
    \\  del KEY                  Delete an entry
    \\  ls                       List keys
    \\  gen [PROFILE]            Generate a password without opening the vault
    \\
    \\Options:
    \\  --allow-empty            Permit empty input for add and set
    \\  -h, --help               Display this help and exit
    \\      --version            Display version information and exit
    \\
    \\After init, set "vault_dir" to the absolute path of DIR in
    \\~/.config/opsec/config.json. Use a private directory (mode 0700).
    \\
;

const Command = enum { init, add, set, get, del, ls, gen, passwd, recover, status };

const Cli = struct {
    command: Command,
    arg: []const u8 = "",
    allow_empty: bool = false,

    fn parse(args: []const [:0]const u8) !Cli {
        if (args.len < 1 or args.len > 3) return error.Usage;

        const cmd = std.meta.stringToEnum(Command, args[0]) orelse return error.Usage;
        const allow_empty = args.len == 3 and (cmd == .add or cmd == .set) and
            std.mem.eql(u8, args[1], "--allow-empty");
        if (args.len == 3 and !allow_empty) return error.Usage;
        const arg = args[args.len - 1];

        switch (cmd) {
            .add, .set, .get, .del => {
                if (args.len < 2) return error.Usage;
                try vault.validateKey(arg);
                return .{ .command = cmd, .arg = arg, .allow_empty = allow_empty };
            },
            .init => {
                if (args.len != 2) return error.Usage;
                return .{ .command = cmd, .arg = arg };
            },
            .gen => return .{ .command = cmd, .arg = if (args.len == 1) "default" else arg },
            else => if (args.len != 1) return error.Usage,
        }

        return .{ .command = cmd };
    }
};

fn run(init: std.process.Init) !void {
    try sys.disableDumps();

    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len == 2) {
        if (std.mem.eql(u8, args[1], "--help") or std.mem.eql(u8, args[1], "-h"))
            return sys.write(1, help);
        if (std.mem.eql(u8, args[1], "--version"))
            return sys.write(1, "opsec " ++ @import("build_options").version ++ "\n");
    }
    const cli = try Cli.parse(args[1..]);
    switch (cli.command) {
        .init => try commands.initialize(init, cli.arg, try config.load(init, .kdf)),
        .gen => try commands.generate(init, try config.load(init, .generator), cli.arg),

        .get => try commands.read(init, cli.arg),
        .ls => try commands.read(init, null),

        .add, .set => try commands.edit(init, if (cli.command == .add) .add else .set, cli.arg, .{
            .input = try config.load(init, .input),
            .allow_empty = cli.allow_empty,
        }),
        .del => try commands.edit(init, .delete, cli.arg, .{}),

        .passwd => try commands.changeAccess(init, .{ .passwd = try config.load(init, .kdf) }),
        .recover => try commands.changeAccess(init, .recover),
        .status => try commands.status(init),
    }
}

pub fn main(init: std.process.Init) u8 {
    run(init) catch |err| {
        const message = switch (err) {
            error.Usage => "usage: opsec COMMAND [ARGUMENTS]\nTry 'opsec --help' for more information.",
            error.InvalidKey => "expected 1–255 UTF-8 bytes without control characters",
            error.EmptyValue => "empty value refused; use --allow-empty before KEY to store it",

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

            error.MissingVaultDir => "set vault_dir in ~/.config/opsec/config.json",
            error.InvalidVaultDir => "expected an absolute vault directory without '..' components",
            error.InvalidConfig => "invalid opsec/config.json",
            error.ConfigReadFailed => "cannot read opsec/config.json",
            error.UnsafeConfigPermissions => "opsec/config.json must be owned by you or root and not writable by group or others",
            error.InvalidKdf => "Argon2id parameters outside supported limits",
            error.UnknownProfile => "unknown generator profile",
            error.InvalidProfile => "invalid generator length or alphabet (at least two distinct symbols required)",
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
