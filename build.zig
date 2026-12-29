const std = @import("std");

const versionString = @import("./build.zig.zon").version;
const semver = std.SemanticVersion.parse(versionString) catch |err| std.debug.panic("semver parsing: {}", .{err});

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .root_source_file = b.path("src/module.zig"),
    });

    addImports(b, mod, target, optimize);

    const lib = b.addLibrary(.{
        .linkage = std.builtin.LinkMode.dynamic,
        .name = "srb-id-pkcs11",
        .root_module = mod,
        .version = semver,
        .use_llvm = true,
        .use_lld = target.result.os.tag != .macos,
    });

    const lib_test = b.addTest(.{
        .root_module = mod,
        .use_llvm = true,
    });

    b.getInstallStep().dependOn(
        &b.addInstallArtifact(
            lib,
            .{ .dylib_symlinks = false },
        ).step,
    );

    const lib_test_run = b.addRunArtifact(lib_test);
    lib_test_run.setCwd(b.path("."));

    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&lib_test_run.step);

    const kcov = b.addSystemCommand(&.{
        "kcov",
        "--clean",
        "--include-path=src/",
        "--exclude-pattern=tests.zig,helper.zig",
        "kcov-out",
    });

    kcov.setCwd(b.path("."));
    kcov.addArtifactArg(lib_test);

    const coverage_step = b.step("coverage", "Generate test coverage");
    coverage_step.dependOn(&kcov.step);
}

fn addImports(b: *std.Build, module: *std.Build.Module, target: std.Build.ResolvedTarget, optimize: std.builtin.Optimize) void {
    const options = b.addOptions();
    options.addOption(std.SemanticVersion, "version", semver);
    module.addImport("options", options.createModule());

    const pcsc_module = b.dependency(
        "pcsc",
        .{
            .target = target,
            .optimize = optimize,
            .link_system_pcsclite = (target.result.os.tag == .linux),
        },
    ).module("pcsc");
    module.addImport("pcsc", pcsc_module);

    const pkcs_module = b.addModule(
        "pkcs",
        .{
            .root_source_file = b.path("src/lib/pkcs.zig"),
            .target = target,
        },
    );
    module.addImport("pkcs", pkcs_module);
}
