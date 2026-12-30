const builtin = @import("builtin");
const pkcs = @import("pkcs");
const std = @import("std");

const HealthyCard = @import("HealthyCard.helper.zig");
const KeyPair = @import("KeyPair.helper.zig");
const ModuleState = @import("../ModuleState.zig").ModuleState;
const object = @import("../session/object.zig");
const operation = @import("../session/operation.zig");
const PublicKeyFile = @import("../smart-card/PublicKeyFile.zig");
const UserType = @import("../smart-card/ReaderState.zig").UserType;
const ReaderRepository = @import("../smart-card/ReaderRepository.zig");

pub const slot_id: pkcs.CK_SLOT_ID = 1;
pub const public_key_handle: pkcs.CK_OBJECT_HANDLE = 0x80000000;
pub const private_key_handle: pkcs.CK_OBJECT_HANDLE = 0x80000008;
pub const public_key_size: usize = 90;
pub const private_key_size: usize = 512;

pub const key_files = [_][]const u8{
    "testdata/1024.key",
    "testdata/2048.key",
};

pub fn loadKeyPair(path: []const u8) !KeyPair {
    if (!builtin.is_test)
        @compileError("not testing");

    return KeyPair.load(std.testing.allocator, std.testing.io, path);
}

pub fn newTestingState(comptime Card: type) ModuleState(Card) {
    if (!builtin.is_test)
        @compileError("not testing");

    const allocator = std.testing.allocator;

    return .{
        .initialized = false,
        .allocator = allocator,
        .io = std.testing.io,
        .smart_card_client = undefined,
        .session_repository = try .init(allocator),
        .reader_repository = .init(allocator),
    };
}

/// Adds a session without objects, for states that use `HealthyCard`.
pub fn addNewSession(state: anytype) !c_ulong {
    if (!builtin.is_test)
        @compileError("not testing");

    return addSession(state, HealthyCard{}, &.{});
}

/// Adds a session with `card` but without objects.
pub fn addNewSessionWithoutKeys(state: anytype, card: anytype) !c_ulong {
    if (!builtin.is_test)
        @compileError("not testing");

    return addSession(state, card, &.{});
}

/// Adds a session holding public and private key objects of `key_pair`.
/// `card` should hold the same key pair.
pub fn addNewSessionWithCard(state: anytype, card: anytype, key_pair: *const KeyPair) !c_ulong {
    if (!builtin.is_test)
        @compileError("not testing");

    const allocator = state.allocator;

    var key_file = PublicKeyFile{
        .id = @splat(0x01),
        .pub_key_file_name = KeyPair.public_key_file_name,
        .priv_key_file_name = KeyPair.private_key_file_name,
        .modulus_len = key_pair.modulus.len,
        .exponent_len = key_pair.public_exponent.len,
        .allow_encrypt = true,
    };
    @memcpy(key_file.modulus[0..key_pair.modulus.len], key_pair.modulus);
    @memcpy(key_file.exponent[0..key_pair.public_exponent.len], key_pair.public_exponent);

    const objects = try allocator.alloc(object.Object, 2);
    errdefer allocator.free(objects);

    objects[0] = .{ .public_key = try .createPublicKeyObject(allocator, key_file, public_key_handle, public_key_size) };
    errdefer objects[0].deinit(allocator);

    objects[1] = .{ .private_key = try .createPrivateKeyObject(allocator, key_file, private_key_handle, private_key_size) };
    errdefer objects[1].deinit(allocator);

    return addSession(state, card, objects);
}

fn addSession(state: anytype, card: anytype, objects: []object.Object) !c_ulong {
    state.session_repository.next_session_id += 1;
    try state.session_repository.sessions.put(state.session_repository.next_session_id, .{
        .allocator = std.testing.allocator,
        .card = card,
        .id = state.session_repository.next_session_id,
        .objects = objects,
        .operation = .none,
        .reader_id = slot_id,
        .closed = false,
        .write_enabled = false,
        .reader_repository = &state.reader_repository,
    });

    return state.session_repository.next_session_id;
}

pub fn getSession(state: anytype, session_handle: c_ulong) @TypeOf(state.session_repository.sessions.getPtr(session_handle).?) {
    return state.session_repository.sessions.getPtr(session_handle) orelse
        @panic("session does not exist");
}

pub const ReaderOptions = struct {
    slot_id: pkcs.CK_SLOT_ID = slot_id,
    card_present: bool = true,
    recognized: bool = true,
    user_type: UserType = .None,
};

pub fn addReader(reader_repository: *ReaderRepository, options: ReaderOptions) !void {
    var buffer: [64]u8 = undefined;
    const name = try std.fmt.bufPrintSentinel(&buffer, "Testing reader {d}", .{options.slot_id}, 0);

    reader_repository.next_reader_id = options.slot_id;
    try reader_repository.addIfNotExists(std.testing.io, name);

    const reader_state = reader_repository.reader_states.getPtr(options.slot_id) orelse unreachable;
    reader_state.card_present = options.card_present;
    reader_state.recognized = options.recognized;
    reader_state.user_type = options.user_type;
}

pub fn login(reader_repository: *ReaderRepository) !void {
    try addReader(reader_repository, .{ .user_type = .User });
}

pub fn expectOperation(
    state: anytype,
    session_handle: c_ulong,
    expected: std.meta.Tag(operation.Operation),
) !void {
    const session = getSession(state, session_handle);
    try std.testing.expectEqual(expected, std.meta.activeTag(session.operation));
}

pub fn deinitTestingState(state: anytype) void {
    if (!builtin.is_test)
        @compileError("not testing");

    state.deinit();
}

// On windows c_long is represented with 32 bits
pub fn uCast(i: anytype) pkcs.CK_ULONG {
    return if (builtin.os.tag == .windows)
        @intCast(i)
    else
        i;
}
