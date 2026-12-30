// TPM 2.0 Part 3: CreatePrimary, Create, Load, Unseal, FlushContext.
// Only transient objects. No persistent handles or hierarchy changes.
// A password session with empty auth provides no bus confidentiality.

const std = @import("std");
const mem = std.mem;
const linux = std.os.linux;

const sys = @import("linux.zig");
const Key = @import("crypto.zig").Key;
const max_binding = @import("crypto.zig").max_binding;

const Device = struct {
    fd: i32,

    fn open() !Device {
        const flags: linux.O = .{ .ACCMODE = .RDWR, .CLOEXEC = true, .NOFOLLOW = true };
        const fd = sys.open(linux.AT.FDCWD, "/dev/tpmrm0", flags, 0) catch |err| switch (err) {
            error.AccessDenied => return error.TpmAccessDenied,
            else => return error.TpmUnavailable,
        };
        return .{ .fd = fd };
    }

    fn exchange(device: Device, request: []const u8, buffer: []u8) ![]const u8 {
        // The resource manager accepts one complete command per write.
        if (linux.write(device.fd, request.ptr, request.len) != request.len) return error.TpmWrite;

        const n = linux.read(device.fd, buffer.ptr, buffer.len);
        if (linux.errno(n) != .SUCCESS) return error.TpmRead;
        return buffer[0..n];
    }
};

pub fn requireDevice() !void {
    const device = try Device.open();
    sys.close(device.fd);
}

pub fn available() bool {
    requireDevice() catch return false;
    return true;
}

pub fn bind(allocator: mem.Allocator, key: *const Key) ![]const u8 {
    const device = try Device.open();
    defer sys.close(device.fd);
    return sealWith(allocator, device, key);
}

pub fn unseal(blob: []const u8, key: *Key) !void {
    const device = try Device.open();
    defer sys.close(device.fd);
    try unsealWith(device, blob, key);
}

const Code = enum(u32) {
    create_primary = 0x131,
    create = 0x153,
    load = 0x157,
    unseal = 0x15e,
    flush = 0x165,
};

// Fixed TPM fields use big-endian wire order.
fn be16(value: u16) [2]u8 {
    return mem.toBytes(mem.nativeToBig(u16, value));
}

fn be32(value: u32) [4]u8 {
    return mem.toBytes(mem.nativeToBig(u32, value));
}

const owner = 0x40000001;
const password_session = be32(9) ++ // authorizationSize
    be32(0x40000009) ++ // TPM_RS_PW
    be16(0) ++ .{0} ++ be16(0); // empty nonce, attributes and auth

const sha256 = be16(0x000b);
const null_algorithm = be16(0x0010);
const empty = be16(0);

// TPMA_OBJECT flags shared by both objects.
const fixed_tpm = 1 << 1;
const fixed_parent = 1 << 4;
const sensitive_data_origin = 1 << 5;
const user_with_auth = 1 << 6;
const no_da = 1 << 10;
const restricted = 1 << 16;
const decrypt = 1 << 17;
const common_attributes = fixed_tpm | fixed_parent | user_with_auth | no_da;

// TPMT_PUBLIC for the owner hierarchy storage parent.
const parent_public = be16(0x0023) ++ // ECC
    sha256 ++ be32(common_attributes | sensitive_data_origin | restricted | decrypt) ++
    empty ++ // authPolicy
    be16(0x0006) ++ be16(128) ++ be16(0x0043) ++ // AES-128-CFB
    null_algorithm ++ // signing scheme
    be16(0x0003) ++ // NIST P-256
    null_algorithm ++ // KDF
    empty ++ empty; // unique point X and Y

// KEYEDHASH with empty authPolicy and NULL scheme. The TPM fills in unique.
const child_prefix = be16(0x0008) ++ sha256 ++ be32(common_attributes) ++ empty ++ null_algorithm;
const child_public = child_prefix ++ empty;

const Packet = struct {
    request: [4096]u8 = undefined,
    response: [4096]u8 = undefined,
    len: usize = 0,

    fn wipe(self: *Packet) void {
        std.crypto.secureZero(u8, &self.request);
        std.crypto.secureZero(u8, &self.response);
    }

    fn put(self: *Packet, bytes: []const u8) void {
        // All fields are fixed size except the pre-validated binding.
        @memcpy(self.request[self.len..][0..bytes.len], bytes);
        self.len += bytes.len;
    }

    fn short(self: *Packet, n: u16) void {
        mem.writeInt(u16, self.request[self.len..][0..2], n, .big);
        self.len += 2;
    }

    fn word(self: *Packet, n: u32) void {
        mem.writeInt(u32, self.request[self.len..][0..4], n, .big);
        self.len += 4;
    }

    fn begin(self: *Packet, code: Code, handle: u32) void {
        self.len = 0;
        self.short(if (code == .flush) 0x8001 else 0x8002);
        self.word(0);
        self.word(@backingInt(code));
        self.word(handle);
        if (code != .flush) self.put(&password_session);
    }

    fn create(self: *Packet, handle: u32, key: ?*const Key) void {
        self.begin(if (key == null) .create_primary else .create, handle);

        const size: u16 = if (key == null) 0 else 32;
        self.short(4 + size);
        self.short(0); // empty userAuth
        self.short(size);
        if (key) |k| self.put(k);

        const public: []const u8 = if (key == null) &parent_public else &child_public;
        self.short(@intCast(public.len));
        self.put(public);

        self.short(0); // outsideInfo
        self.word(0); // no creation PCRs
    }

    fn send(self: *Packet, device: Device, handle: ?*u32) ![]const u8 {
        mem.writeInt(u32, self.request[2..6], @intCast(self.len), .big);
        const result = try device.exchange(self.request[0..self.len], &self.response);

        if (result.len < 10 or mem.readInt(u32, result[2..6], .big) != result.len) return error.TpmResponse;
        if (mem.readInt(u32, result[6..10], .big) != 0) return error.TpmRejected;
        if (!mem.eql(u8, result[0..2], self.request[0..2])) return error.TpmResponse;
        if (self.request[1] == 1) return result[10..];

        const offset: usize = if (handle != null) 14 else 10;
        if (result.len < offset + 4 + 5) return error.TpmResponse;
        const n = mem.readInt(u32, result[offset..][0..4], .big);
        if (n != result.len - offset - 9) return error.TpmResponse;

        if (handle) |h| h.* = mem.readInt(u32, result[10..14], .big);
        return result[offset + 4 ..][0..n];
    }

    fn primary(self: *Packet, device: Device) !u32 {
        self.create(owner, null);
        var parent: u32 = undefined;
        _ = try self.send(device, &parent);
        return parent;
    }

    fn flush(self: *Packet, device: Device, handle: u32) void {
        self.begin(.flush, handle);
        _ = self.send(device, null) catch return; // closing tpmrm also releases handles
    }
};

// The on-disk binding is exactly TPM2B_PRIVATE || TPM2B_PUBLIC, in wire order.
fn bindingLength(blob: []const u8) !usize {
    if (blob.len < 4) return error.InvalidBinding;
    const pos = 2 + @as(usize, mem.readInt(u16, blob[0..2], .big));
    if (pos == 2 or pos + 2 > blob.len) return error.InvalidBinding;

    const n = mem.readInt(u16, blob[pos..][0..2], .big);
    const end = pos + 2 + n;
    if (end > blob.len or end > max_binding or n != child_prefix.len + 2 + 32) return error.InvalidBinding;
    if (!mem.startsWith(u8, blob[pos + 2 .. end], &(child_prefix ++ be16(32)))) return error.InvalidBinding;
    return end;
}

fn sealWith(allocator: mem.Allocator, device: Device, key: *const Key) ![]const u8 {
    var packet: Packet = .{};
    defer packet.wipe();

    const parent = try packet.primary(device);
    defer packet.flush(device, parent);

    packet.create(parent, key);
    const response = try packet.send(device, null);
    const length = try bindingLength(response);
    const blob = try allocator.dupe(u8, response[0..length]);
    errdefer allocator.free(blob);

    // Never commit a binding until the device has successfully reopened it.
    var check: Key = undefined;
    defer std.crypto.secureZero(u8, &check);
    try loadAndUnseal(&packet, device, parent, blob, &check);
    if (!std.crypto.timing_safe.eql(Key, check, key.*)) return error.InvalidBinding;
    return blob;
}

fn unsealWith(device: Device, blob: []const u8, key: *Key) !void {
    if (try bindingLength(blob) != blob.len) return error.InvalidBinding;

    var packet: Packet = .{};
    defer packet.wipe();

    const parent = try packet.primary(device);
    defer packet.flush(device, parent);
    try loadAndUnseal(&packet, device, parent, blob, key);
}

fn loadAndUnseal(packet: *Packet, device: Device, parent: u32, blob: []const u8, key: *Key) !void {
    packet.begin(.load, parent);
    packet.put(blob);
    var child: u32 = undefined;
    _ = try packet.send(device, &child);
    defer packet.flush(device, child);

    packet.begin(.unseal, child);
    const secret = try packet.send(device, null);
    if (secret.len != 34 or mem.readInt(u16, secret[0..2], .big) != 32) return error.TpmResponse;
    @memcpy(key, secret[2..]);
}

test "reject malformed TPM objects before sending them" {
    try std.testing.expectError(error.InvalidBinding, bindingLength(""));
    try std.testing.expectError(error.InvalidBinding, bindingLength("\xff\xff\x00\x00"));
    try std.testing.expectError(error.InvalidBinding, bindingLength("\x00\x01x\x00\x01y"));
}
