const pcsc = @import("pcsc");
const pkcs = @import("pkcs");
const std = @import("std");

const FailureCard = @import("FailureCard.helper.zig").FailureCard;
const HealthyCard = @import("HealthyCard.helper.zig");
const p11_slot_and_token = @import("../p11_slot_and_token.zig");
const test_helpers = @import("test.helper.zig");

const rsa_mechanisms = [_]pkcs.CK_MECHANISM_TYPE{
    pkcs.CKM_RSA_PKCS,
    pkcs.CKM_RSA_X_509,
    pkcs.CKM_MD5_RSA_PKCS,
    pkcs.CKM_SHA1_RSA_PKCS,
    pkcs.CKM_RIPEMD160_RSA_PKCS,
    pkcs.CKM_SHA256_RSA_PKCS,
    pkcs.CKM_SHA384_RSA_PKCS,
    pkcs.CKM_SHA512_RSA_PKCS,
};

const digest_mechanisms = [_]pkcs.CK_MECHANISM_TYPE{
    pkcs.CKM_MD5,
    pkcs.CKM_SHA_1,
    pkcs.CKM_RIPEMD160,
    pkcs.CKM_SHA256,
    pkcs.CKM_SHA384,
    pkcs.CKM_SHA512,
};

const mechanism_count = rsa_mechanisms.len + digest_mechanisms.len;

/// Connects `state` to the PC/SC service. Tests that need the service
/// are skipped when it is not running.
fn connectOrSkip(state: anytype) !void {
    state.smart_card_client = pcsc.Client.init(.USER) catch return error.SkipZigTest;
}

fn deactivateReader(state: anytype, slot_id: pkcs.CK_SLOT_ID) void {
    state.reader_repository.reader_states.getPtr(slot_id).?.active = false;
}

/// The order of slots is not specified.
fn expectSlots(expected: []const pkcs.CK_SLOT_ID, actual: []pkcs.CK_SLOT_ID) !void {
    std.mem.sort(pkcs.CK_SLOT_ID, actual, {}, std.sort.asc(pkcs.CK_SLOT_ID));
    try std.testing.expectEqualSlices(pkcs.CK_SLOT_ID, expected, actual);
}

/// The error for a reader unknown to PC/SC depends on the platform.
fn expectReaderError(result: anytype) !void {
    if (result) |_| {
        return error.TestUnexpectedResult;
    } else |err| switch (err) {
        error.DeviceError, error.GeneralError => {},
        else => return err,
    }
}

test "getSlotList cryptoki initialization" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    var count: pkcs.CK_ULONG = 0;
    const result = p11_slot_and_token.getSlotList(&testing_state, pkcs.CK_FALSE, null, &count);
    try std.testing.expectError(error.CryptokiNotInitialized, result);
}

test "getSlotList bad arguments" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;

    const result = p11_slot_and_token.getSlotList(&testing_state, pkcs.CK_FALSE, null, null);
    try std.testing.expectError(error.ArgumentsBad, result);
}

test "getSlotList" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    testing_state.reader_repository.scanned = true;
    try test_helpers.addReader(&testing_state.reader_repository, .{ .slot_id = 1, .card_present = false });
    try test_helpers.addReader(&testing_state.reader_repository, .{ .slot_id = 2 });
    try test_helpers.addReader(&testing_state.reader_repository, .{ .slot_id = 3 });
    deactivateReader(&testing_state, 3);

    var slot_list: [4]pkcs.CK_SLOT_ID = @splat(0);
    var count: pkcs.CK_ULONG = slot_list.len;
    try p11_slot_and_token.getSlotList(&testing_state, pkcs.CK_FALSE, &slot_list, &count);
    try std.testing.expectEqual(2, count);
    try expectSlots(&.{ 1, 2 }, slot_list[0..2]);
    try std.testing.expectEqualSlices(pkcs.CK_SLOT_ID, &.{ 0, 0 }, slot_list[2..]);

    count = slot_list.len;
    try p11_slot_and_token.getSlotList(&testing_state, pkcs.CK_TRUE, &slot_list, &count);
    try std.testing.expectEqual(1, count);
    try std.testing.expectEqual(2, slot_list[0]);
}

test "getSlotList without readers" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    testing_state.reader_repository.scanned = true;

    var slot_list: [1]pkcs.CK_SLOT_ID = .{42};
    var count: pkcs.CK_ULONG = slot_list.len;
    try p11_slot_and_token.getSlotList(&testing_state, pkcs.CK_FALSE, &slot_list, &count);
    try std.testing.expectEqual(0, count);
    try std.testing.expectEqual(42, slot_list[0]);
}

test "getSlotList buffer too small returns required length" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    testing_state.reader_repository.scanned = true;
    try test_helpers.addReader(&testing_state.reader_repository, .{ .slot_id = 1 });
    try test_helpers.addReader(&testing_state.reader_repository, .{ .slot_id = 2 });

    var slot_list: [1]pkcs.CK_SLOT_ID = .{42};
    var count: pkcs.CK_ULONG = slot_list.len;
    const result = p11_slot_and_token.getSlotList(&testing_state, pkcs.CK_FALSE, &slot_list, &count);
    try std.testing.expectError(error.BufferTooSmall, result);
    try std.testing.expectEqual(2, count);
    try std.testing.expectEqual(42, slot_list[0]);
}

test "getSlotList size query scans readers" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    try connectOrSkip(&testing_state);
    defer testing_state.smart_card_client.deinit() catch {};

    testing_state.initialized = true;
    try test_helpers.addReader(&testing_state.reader_repository, .{});

    var count: pkcs.CK_ULONG = 0;
    try p11_slot_and_token.getSlotList(&testing_state, pkcs.CK_FALSE, null, &count);

    try std.testing.expect(testing_state.reader_repository.scanned);
    const reader_state = try testing_state.reader_repository.get(testing_state.io, test_helpers.slot_id);
    try std.testing.expect(!reader_state.active);

    // Only the readers that are really connected are counted
    const slots = try testing_state.reader_repository.listSlots(testing_state.io, false);
    try std.testing.expectEqual(slots.count, count);
}

test "getSlotInfo cryptoki initialization" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    var info: pkcs.CK_SLOT_INFO = undefined;
    const result = p11_slot_and_token.getSlotInfo(&testing_state, test_helpers.slot_id, &info);
    try std.testing.expectError(error.CryptokiNotInitialized, result);
}

test "getSlotInfo bad arguments" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    try test_helpers.addReader(&testing_state.reader_repository, .{});

    const result = p11_slot_and_token.getSlotInfo(&testing_state, test_helpers.slot_id, null);
    try std.testing.expectError(error.ArgumentsBad, result);
}

test "getSlotInfo invalid slot" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;

    var info: pkcs.CK_SLOT_INFO = undefined;
    const result1 = p11_slot_and_token.getSlotInfo(&testing_state, test_helpers.slot_id, &info);
    try std.testing.expectError(error.SlotIdInvalid, result1);

    try test_helpers.addReader(&testing_state.reader_repository, .{});
    deactivateReader(&testing_state, test_helpers.slot_id);

    const result2 = p11_slot_and_token.getSlotInfo(&testing_state, test_helpers.slot_id, &info);
    try std.testing.expectError(error.SlotIdInvalid, result2);
}

test "getSlotInfo unreachable reader" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    try connectOrSkip(&testing_state);
    defer testing_state.smart_card_client.deinit() catch {};

    testing_state.initialized = true;
    try test_helpers.addReader(&testing_state.reader_repository, .{});

    var info: pkcs.CK_SLOT_INFO = undefined;
    try expectReaderError(p11_slot_and_token.getSlotInfo(&testing_state, test_helpers.slot_id, &info));
}

test "getTokenInfo cryptoki initialization" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    var info: pkcs.CK_TOKEN_INFO = undefined;
    const result = p11_slot_and_token.getTokenInfo(&testing_state, test_helpers.slot_id, &info);
    try std.testing.expectError(error.CryptokiNotInitialized, result);
}

test "getTokenInfo bad arguments" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    try test_helpers.addReader(&testing_state.reader_repository, .{});

    const result = p11_slot_and_token.getTokenInfo(&testing_state, test_helpers.slot_id, null);
    try std.testing.expectError(error.ArgumentsBad, result);
}

test "getTokenInfo invalid slot" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;

    var info: pkcs.CK_TOKEN_INFO = undefined;
    const result1 = p11_slot_and_token.getTokenInfo(&testing_state, test_helpers.slot_id, &info);
    try std.testing.expectError(error.SlotIdInvalid, result1);

    try test_helpers.addReader(&testing_state.reader_repository, .{});
    deactivateReader(&testing_state, test_helpers.slot_id);

    const result2 = p11_slot_and_token.getTokenInfo(&testing_state, test_helpers.slot_id, &info);
    try std.testing.expectError(error.SlotIdInvalid, result2);
}

test "getTokenInfo unreachable reader" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    try connectOrSkip(&testing_state);
    defer testing_state.smart_card_client.deinit() catch {};

    testing_state.initialized = true;
    try test_helpers.addReader(&testing_state.reader_repository, .{});

    var info: pkcs.CK_TOKEN_INFO = undefined;
    try expectReaderError(p11_slot_and_token.getTokenInfo(&testing_state, test_helpers.slot_id, &info));
}

test "getMechanismList cryptoki initialization" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    var count: pkcs.CK_ULONG = 0;
    const result = p11_slot_and_token.getMechanismList(&testing_state, test_helpers.slot_id, null, &count);
    try std.testing.expectError(error.CryptokiNotInitialized, result);
}

test "getMechanismList bad arguments" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    try test_helpers.addReader(&testing_state.reader_repository, .{});

    const result = p11_slot_and_token.getMechanismList(&testing_state, test_helpers.slot_id, null, null);
    try std.testing.expectError(error.ArgumentsBad, result);
}

test "getMechanismList token state" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    var count: pkcs.CK_ULONG = 0;

    const result1 = p11_slot_and_token.getMechanismList(&testing_state, test_helpers.slot_id, null, &count);
    try std.testing.expectError(error.SlotIdInvalid, result1);

    try test_helpers.addReader(&testing_state.reader_repository, .{ .card_present = false });
    const result2 = p11_slot_and_token.getMechanismList(&testing_state, test_helpers.slot_id, null, &count);
    try std.testing.expectError(error.TokenNoPresent, result2);

    try test_helpers.addReader(&testing_state.reader_repository, .{ .recognized = false });
    const result3 = p11_slot_and_token.getMechanismList(&testing_state, test_helpers.slot_id, null, &count);
    try std.testing.expectError(error.TokenNotRecognized, result3);

    deactivateReader(&testing_state, test_helpers.slot_id);
    const result4 = p11_slot_and_token.getMechanismList(&testing_state, test_helpers.slot_id, null, &count);
    try std.testing.expectError(error.SlotIdInvalid, result4);
}

test "getMechanismList" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    try test_helpers.addReader(&testing_state.reader_repository, .{});

    var count: pkcs.CK_ULONG = 0;
    try p11_slot_and_token.getMechanismList(&testing_state, test_helpers.slot_id, null, &count);
    try std.testing.expectEqual(mechanism_count, count);

    var mechanisms: [mechanism_count]pkcs.CK_MECHANISM_TYPE = undefined;
    try p11_slot_and_token.getMechanismList(&testing_state, test_helpers.slot_id, &mechanisms, &count);
    try std.testing.expectEqual(mechanism_count, count);
    try std.testing.expectEqualSlices(pkcs.CK_MECHANISM_TYPE, &(rsa_mechanisms ++ digest_mechanisms), &mechanisms);
}

test "getMechanismList buffer too small" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    try test_helpers.addReader(&testing_state.reader_repository, .{});

    var mechanisms: [mechanism_count - 1]pkcs.CK_MECHANISM_TYPE = undefined;
    var count: pkcs.CK_ULONG = mechanisms.len;
    const result = p11_slot_and_token.getMechanismList(&testing_state, test_helpers.slot_id, &mechanisms, &count);
    try std.testing.expectError(error.BufferTooSmall, result);
}

test "getMechanismInfo cryptoki initialization" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    var info: pkcs.CK_MECHANISM_INFO = undefined;
    const result = p11_slot_and_token.getMechanismInfo(&testing_state, test_helpers.slot_id, pkcs.CKM_SHA256, &info);
    try std.testing.expectError(error.CryptokiNotInitialized, result);
}

test "getMechanismInfo token state" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    var info: pkcs.CK_MECHANISM_INFO = undefined;

    const result1 = p11_slot_and_token.getMechanismInfo(&testing_state, test_helpers.slot_id, pkcs.CKM_SHA256, &info);
    try std.testing.expectError(error.SlotIdInvalid, result1);

    try test_helpers.addReader(&testing_state.reader_repository, .{ .card_present = false });
    const result2 = p11_slot_and_token.getMechanismInfo(&testing_state, test_helpers.slot_id, pkcs.CKM_SHA256, &info);
    try std.testing.expectError(error.TokenNoPresent, result2);

    try test_helpers.addReader(&testing_state.reader_repository, .{ .recognized = false });
    const result3 = p11_slot_and_token.getMechanismInfo(&testing_state, test_helpers.slot_id, pkcs.CKM_SHA256, &info);
    try std.testing.expectError(error.TokenNotRecognized, result3);

    deactivateReader(&testing_state, test_helpers.slot_id);
    const result4 = p11_slot_and_token.getMechanismInfo(&testing_state, test_helpers.slot_id, pkcs.CKM_SHA256, &info);
    try std.testing.expectError(error.SlotIdInvalid, result4);
}

test "getMechanismInfo bad arguments" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    try test_helpers.addReader(&testing_state.reader_repository, .{});

    const result = p11_slot_and_token.getMechanismInfo(&testing_state, test_helpers.slot_id, pkcs.CKM_SHA256, null);
    try std.testing.expectError(error.ArgumentsBad, result);
}

test "getMechanismInfo invalid mechanism" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    try test_helpers.addReader(&testing_state.reader_repository, .{});

    var info: pkcs.CK_MECHANISM_INFO = undefined;
    const result = p11_slot_and_token.getMechanismInfo(&testing_state, test_helpers.slot_id, pkcs.CKM_VENDOR_DEFINED, &info);
    try std.testing.expectError(error.MechanismInvalid, result);
}

test "getMechanismInfo" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    try test_helpers.addReader(&testing_state.reader_repository, .{});

    var info: pkcs.CK_MECHANISM_INFO = undefined;

    for (rsa_mechanisms) |mechanism| {
        try p11_slot_and_token.getMechanismInfo(&testing_state, test_helpers.slot_id, mechanism, &info);
        try std.testing.expectEqual(1024, info.ulMinKeySize);
        try std.testing.expectEqual(2048, info.ulMaxKeySize);
        try std.testing.expectEqual(pkcs.CKF_HW | pkcs.CKF_SIGN | pkcs.CKF_VERIFY, info.flags);
    }

    for (digest_mechanisms) |mechanism| {
        try p11_slot_and_token.getMechanismInfo(&testing_state, test_helpers.slot_id, mechanism, &info);
        try std.testing.expectEqual(0, info.ulMinKeySize);
        try std.testing.expectEqual(0, info.ulMaxKeySize);
        try std.testing.expectEqual(pkcs.CKF_DIGEST, info.flags);
    }

    try p11_slot_and_token.getMechanismInfo(&testing_state, test_helpers.slot_id, pkcs.CKM_RSA_PKCS_KEY_PAIR_GEN, &info);
    try std.testing.expectEqual(1024, info.ulMinKeySize);
    try std.testing.expectEqual(2048, info.ulMaxKeySize);
    try std.testing.expectEqual(pkcs.CKF_HW | pkcs.CKF_GENERATE_KEY_PAIR, info.flags);
}

test "initToken not supported" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    try std.testing.expectError(error.FunctionNotSupported, p11_slot_and_token.initToken(&testing_state, test_helpers.slot_id, null, 0, null));
}

test "initPIN not supported" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    try std.testing.expectError(error.FunctionNotSupported, p11_slot_and_token.initPIN(&testing_state, 0, null, 0));
}

test "setPIN invalid session handle" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;

    const result = p11_slot_and_token.setPIN(&testing_state, 42, null, 0, null, 0);
    try std.testing.expectError(error.SessionHandleInvalid, result);
}

test "setPIN read only session" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithoutKeys(&testing_state, HealthyCard{});

    var old_pin = "1234".*;
    var new_pin = "5678".*;
    const result = p11_slot_and_token.setPIN(&testing_state, id, &old_pin, old_pin.len, &new_pin, new_pin.len);
    try std.testing.expectError(error.SessionReadOnly, result);
}

test "setPIN bad arguments" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithoutKeys(&testing_state, HealthyCard{});
    test_helpers.getSession(&testing_state, id).write_enabled = true;

    var pin = "1234".*;
    const result1 = p11_slot_and_token.setPIN(&testing_state, id, null, pin.len, &pin, pin.len);
    try std.testing.expectError(error.ArgumentsBad, result1);

    const result2 = p11_slot_and_token.setPIN(&testing_state, id, &pin, pin.len, null, pin.len);
    try std.testing.expectError(error.ArgumentsBad, result2);
}

test "setPIN invalid pin" {
    const Card = FailureCard(HealthyCard);
    var testing_state = test_helpers.newTestingState(Card);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithoutKeys(&testing_state, Card.init(.{}, .{}));
    test_helpers.getSession(&testing_state, id).write_enabled = true;

    var valid = "1234".*;
    var short = "123".*;
    var long = "123456789".*;
    var letters = "12a4".*;

    const result1 = p11_slot_and_token.setPIN(&testing_state, id, &short, short.len, &valid, valid.len);
    try std.testing.expectError(error.PinLenRange, result1);

    const result2 = p11_slot_and_token.setPIN(&testing_state, id, &valid, valid.len, &long, long.len);
    try std.testing.expectError(error.PinLenRange, result2);

    const result3 = p11_slot_and_token.setPIN(&testing_state, id, &letters, letters.len, &valid, valid.len);
    try std.testing.expectError(error.PinInvalid, result3);

    const result4 = p11_slot_and_token.setPIN(&testing_state, id, &valid, valid.len, &letters, letters.len);
    try std.testing.expectError(error.PinInvalid, result4);

    // The card must not be reached with a malformed PIN
    try std.testing.expectEqual(0, test_helpers.getSession(&testing_state, id).card.call_index);
}

test "setPIN" {
    const Card = FailureCard(HealthyCard);
    var testing_state = test_helpers.newTestingState(Card);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    try test_helpers.addReader(&testing_state.reader_repository, .{});
    const id = try test_helpers.addNewSessionWithoutKeys(&testing_state, Card.init(.{}, .{}));
    test_helpers.getSession(&testing_state, id).write_enabled = true;

    var old_pin = "1234".*;
    var new_pin = "5678".*;
    try p11_slot_and_token.setPIN(&testing_state, id, &old_pin, old_pin.len, &new_pin, new_pin.len);

    // The old PIN is verified, and then changed
    try std.testing.expectEqual(2, test_helpers.getSession(&testing_state, id).card.call_index);
}

test "setPIN card failure" {
    const Card = FailureCard(HealthyCard);

    // Fail PIN verification, then PIN change
    for (0..2) |fail_index| {
        var testing_state = test_helpers.newTestingState(Card);
        defer test_helpers.deinitTestingState(&testing_state);

        testing_state.initialized = true;
        try test_helpers.addReader(&testing_state.reader_repository, .{});
        const card = Card.init(.{}, .{ .fail_index = fail_index, .err = error.DeviceRemoved });
        const id = try test_helpers.addNewSessionWithoutKeys(&testing_state, card);
        test_helpers.getSession(&testing_state, id).write_enabled = true;

        var old_pin = "1234".*;
        var new_pin = "5678".*;
        const result = p11_slot_and_token.setPIN(&testing_state, id, &old_pin, old_pin.len, &new_pin, new_pin.len);
        try std.testing.expectError(error.DeviceRemoved, result);
        try std.testing.expect(test_helpers.getSession(&testing_state, id).card.has_induced_failure);
    }
}

test "waitForSlotEvent not supported" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    try std.testing.expectError(error.FunctionNotSupported, p11_slot_and_token.waitForSlotEvent(&testing_state, 0, null, null));
}
