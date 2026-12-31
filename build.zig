const std = @import("std");

pub fn build(b: *std.Build) void {
    const optimize = b.standardOptimizeOption(.{});
    const mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = b.standardTargetOptions(.{}),
        .optimize = optimize,
        .strip = if (optimize == .debug) null else true,
    });
    const options = b.addOptions();
    const manifest = @import("build.zig.zon");
    options.addOption([]const u8, "version", manifest.version);
    mod.addOptions("build_options", options);
    mod.addAnonymousImport("vault-v1", .{ .root_source_file = b.path("tests/vault-v1.bin") });

    const exe = b.addExecutable(.{ .name = "opsec", .root_module = mod });
    b.installArtifact(exe);

    const tests = b.addRunArtifact(b.addTest(.{ .root_module = mod }));

    const driver = b.addExecutable(.{
        .name = "test-tty",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/tty.zig"),
            .target = b.graph.host,
            .optimize = optimize,
        }),
    });
    driver.root_module.addAnonymousImport("sys", .{ .root_source_file = b.path("src/linux.zig") });

    const cli = b.addSystemCommand(&.{"bash"});
    cli.addFileArg(b.path("tests/cli.sh"));
    cli.addArtifactArg(exe);
    cli.addArtifactArg(driver);
    cli.addFileArg(b.path("tests/vault-v1.bin"));
    if (b.option(bool, "allow-missing-tpm", "Allow partial test coverage when the TPM is unavailable") orelse false)
        cli.addArg("--allow-missing-tpm");

    const step = b.step("test", "Run unit and CLI tests including the required TPM lifecycle");
    step.dependOn(&tests.step);
    step.dependOn(&cli.step);
}
