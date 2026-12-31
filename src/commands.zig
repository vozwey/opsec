const std = @import("std");
const Init = std.process.Init;
const Allocator = std.mem.Allocator;
const wipe = std.crypto.secureZero;

const sys = @import("linux.zig");
const storage = @import("storage.zig");
const tty = @import("terminal.zig");
const config = @import("config.zig");
const Input = config.Input;
const generator = @import("generator.zig");
const db = @import("vault.zig");
const crypto = @import("crypto.zig");
const tpm = @import("tpm.zig");

pub fn generate(init: Init, profiles: generator.Profiles, name: []const u8) !void {
    const value = try generator.generate(profiles, init.arena.allocator(), init.io, name);
    defer wipe(u8, value);
    try sys.write(1, value);
}

fn load(allocator: Allocator, dir: i32) !crypto.Envelope {
    const bytes = try storage.load(allocator, dir);
    return crypto.Envelope.parse(bytes);
}

fn bindingStatus(init: Init) ![]const u8 {
    const path = try config.vaultDir(init);
    const dir = try storage.directory(path, .existing);
    defer sys.close(dir);

    const envelope = try load(init.arena.allocator(), dir);
    return if (envelope.header.binding.len == 0) "binding: absent\n" else "binding: present\n";
}

pub fn status(init: Init) !void {
    const binding = bindingStatus(init) catch |err| switch (err) {
        error.FileNotFound => "binding: no vault\n",
        else => return err,
    };

    try sys.write(1, binding);
    try sys.write(1, if (tpm.available()) "device: accessible\n" else "device: unavailable\n");
}

pub fn initialize(init: Init, path: []const u8, kdf: crypto.Kdf) !void {
    try config.validateDir(path);
    try storage.ensureAbsent(path);
    try tpm.requireDevice();

    var password: tty.Password = .{};
    defer password.wipe();
    try password.create();

    const allocator = init.arena.allocator();
    var key: crypto.Key = undefined;
    defer wipe(u8, &key);
    try init.io.randomSecure(&key);

    var header: crypto.Header = .{};
    try header.wrap(init.io, kdf, password.bytes(), &key);
    password.wipe();
    header.binding = try tpm.bind(allocator, &key);

    const empty: [4]u8 = @splat(0);
    const bytes = try header.seal(allocator, init.io, &key, &empty);

    const dir = try storage.directory(path, .create);
    defer sys.close(dir);
    try storage.lock(dir);
    try storage.save(dir, init.io, bytes, .create_only);
}

// The index borrows its keys and values from plaintext until the command exits.
const Snapshot = struct {
    plaintext: []u8,
    vault: db.Vault,

    fn decrypt(allocator: Allocator, envelope: crypto.Envelope, key: *const crypto.Key) !Snapshot {
        const plaintext = try allocator.alloc(u8, envelope.ciphertext.len);
        errdefer wipe(u8, plaintext);

        try envelope.open(key, plaintext);
        const vault = try db.Vault.parse(allocator, plaintext);
        return .{ .plaintext = plaintext, .vault = vault };
    }

    fn unlock(allocator: Allocator, envelope: crypto.Envelope, key: *crypto.Key) !Snapshot {
        if (envelope.header.binding.len == 0) return error.RecoveryRequired;
        try tpm.unseal(envelope.header.binding, key);
        return decrypt(allocator, envelope, key);
    }
};

pub fn read(init: Init, name: ?[]const u8) !void {
    const path = try config.vaultDir(init);
    const dir = try storage.directory(path, .existing);
    defer sys.close(dir);

    const allocator = init.arena.allocator();
    const envelope = try load(allocator, dir);

    var key: crypto.Key = undefined;
    defer wipe(u8, &key);
    const snapshot = try Snapshot.unlock(allocator, envelope, &key);
    defer wipe(u8, snapshot.plaintext);

    if (name) |entry_name| {
        const value = try snapshot.vault.get(entry_name);
        return sys.write(1, value);
    }

    for (snapshot.vault.entries()) |entry| {
        try sys.write(1, entry.key);
        try sys.write(1, "\n");
    }
}

const Edit = enum { add, set, delete };
const EditOptions = struct {
    input: Input = .{},
    allow_empty: bool = false,
};

pub fn edit(init: Init, operation: Edit, name: []const u8, options: EditOptions) !void {
    const path = try config.vaultDir(init);
    const dir = try storage.directory(path, .existing);
    defer sys.close(dir);
    const allocator = init.arena.allocator();

    // Drain pipelines before locking. Prompt only after checking the key.
    const needs_value = operation != .delete;
    const buffer = try allocator.alloc(u8, if (needs_value) db.max_value + 1 else 0);
    defer wipe(u8, buffer);

    const interactive = needs_value and tty.interactive();
    var value: []const u8 = "";
    if (needs_value and !interactive)
        value = try options.input.apply(try sys.read(0, buffer), options.allow_empty);

    try storage.lock(dir);
    const envelope = try load(allocator, dir);

    var key: crypto.Key = undefined;
    defer wipe(u8, &key);
    var snapshot = try Snapshot.unlock(allocator, envelope, &key);
    defer wipe(u8, snapshot.plaintext);
    const vault = &snapshot.vault;

    if (interactive) {
        switch (operation) {
            .add => _ = try vault.checkAdd(name),
            .set => _ = try vault.get(name),
            .delete => unreachable,
        }
        value = try options.input.apply(try tty.hiddenLine(0, "Value: ", buffer), options.allow_empty);
    }

    switch (operation) {
        .add => try vault.add(allocator, name, value),
        .set => try vault.set(name, value),
        .delete => try vault.remove(name),
    }

    const encoded = try vault.encode(allocator);
    defer wipe(u8, encoded);
    const bytes = try envelope.header.seal(allocator, init.io, &key, encoded);
    try storage.save(dir, init.io, bytes, .replace);
}

const AccessChange = union(enum) { passwd: crypto.Kdf, recover };

pub fn changeAccess(init: Init, change: AccessChange) !void {
    const path = try config.vaultDir(init);
    const dir = try storage.directory(path, .existing);
    defer sys.close(dir);
    try storage.lock(dir);

    const allocator = init.arena.allocator();
    const envelope = try load(allocator, dir);
    var header = envelope.header;

    var password: tty.Password = .{};
    defer password.wipe();
    try password.ask("Recovery password: ");

    var key: crypto.Key = undefined;
    defer wipe(u8, &key);
    try header.unwrap(init.io, password.bytes(), &key);
    const snapshot = try Snapshot.decrypt(allocator, envelope, &key);
    defer wipe(u8, snapshot.plaintext);

    // Only explicit recovery may replace a missing or inaccessible TPM.
    const kdf = switch (change) {
        .recover => header.params(),
        .passwd => |new_kdf| blk: {
            var check: crypto.Key = undefined;
            defer wipe(u8, &check);
            tpm.unseal(header.binding, &check) catch return error.RecoveryRequired;
            if (!std.crypto.timing_safe.eql(crypto.Key, check, key)) return error.RecoveryRequired;

            password.wipe();
            try password.create();
            break :blk new_kdf;
        },
    };

    try init.io.randomSecure(&key);
    try header.wrap(init.io, kdf, password.bytes(), &key);
    password.wipe();
    header.binding = try tpm.bind(allocator, &key);

    const bytes = try header.seal(allocator, init.io, &key, snapshot.plaintext);
    try storage.save(dir, init.io, bytes, .replace);
}
