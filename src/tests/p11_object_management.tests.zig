const pkcs = @import("pkcs");
const std = @import("std");

const HealthyCard = @import("HealthyCard.helper.zig");
const KeyPair = @import("KeyPair.helper.zig");
const p11_object_management = @import("../p11_object_management.zig");
const test_helpers = @import("test.helper.zig");

test "createObject not supported" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    try std.testing.expectError(error.FunctionNotSupported, p11_object_management.createObject(&testing_state, 0, null, 0, null));
}

test "copyObject not supported" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    try std.testing.expectError(error.FunctionNotSupported, p11_object_management.copyObject(&testing_state, 0, 0, null, 0, null));
}

test "destroyObject not supported" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    try std.testing.expectError(error.FunctionNotSupported, p11_object_management.destroyObject(&testing_state, 0, 0));
}

test "getObjectSize cryptoki initialization" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    try std.testing.expectError(error.CryptokiNotInitialized, p11_object_management.getObjectSize(&testing_state, 0, 0, null));
}

test "getObjectSize invalid session handle" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;

    var size: pkcs.CK_ULONG = 0;
    const result = p11_object_management.getObjectSize(&testing_state, 42, test_helpers.public_key_handle, &size);
    try std.testing.expectError(error.SessionHandleInvalid, result);
    try std.testing.expectEqual(0, size);
}

test "getObjectSize bad arguments" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSession(&testing_state);

    try std.testing.expectError(error.ArgumentsBad, p11_object_management.getObjectSize(&testing_state, id, test_helpers.public_key_handle, null));
}

test "getObjectSize invalid object handle" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    var size: pkcs.CK_ULONG = 7;
    const result = p11_object_management.getObjectSize(&testing_state, id, 0x1, &size);
    try std.testing.expectError(error.ObjectHandleInvalid, result);
    try std.testing.expectEqual(7, size);
}

test "getObjectSize" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    var size: pkcs.CK_ULONG = 0;
    try p11_object_management.getObjectSize(&testing_state, id, test_helpers.public_key_handle, &size);
    try std.testing.expectEqual(test_helpers.public_key_size, size);

    try test_helpers.login(&testing_state.reader_repository);

    try p11_object_management.getObjectSize(&testing_state, id, test_helpers.private_key_handle, &size);
    try std.testing.expectEqual(test_helpers.private_key_size, size);
}

test "getObjectSize private object requires login" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    var size: pkcs.CK_ULONG = 7;
    const result = p11_object_management.getObjectSize(&testing_state, id, test_helpers.private_key_handle, &size);
    try std.testing.expectError(error.ObjectHandleInvalid, result);
    try std.testing.expectEqual(7, size);
}

test "setAttributeValue not supported" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    try std.testing.expectError(error.FunctionNotSupported, p11_object_management.setAttributeValue(&testing_state, 0, 0, null, 0));
}

test "getAttributeValue cryptoki initialization" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    try std.testing.expectError(error.CryptokiNotInitialized, p11_object_management.getAttributeValue(&testing_state, 0, 0, null, 0));
}

test "getAttributeValue invalid session handle" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;

    var template = [_]pkcs.CK_ATTRIBUTE{.{ .type = pkcs.CKA_CLASS }};
    const result = p11_object_management.getAttributeValue(&testing_state, 42, test_helpers.public_key_handle, &template, template.len);
    try std.testing.expectError(error.SessionHandleInvalid, result);
}

test "getAttributeValue bad arguments" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    // Null template
    try std.testing.expectError(
        error.ArgumentsBad,
        p11_object_management.getAttributeValue(&testing_state, id, test_helpers.public_key_handle, null, 1),
    );

    // Empty template
    var template = [_]pkcs.CK_ATTRIBUTE{.{ .type = pkcs.CKA_CLASS }};
    try std.testing.expectError(
        error.ArgumentsBad,
        p11_object_management.getAttributeValue(&testing_state, id, test_helpers.public_key_handle, &template, 0),
    );

    // The template must be left untouched.
    try std.testing.expectEqual(0, template[0].ulValueLen);
}

test "getAttributeValue invalid object handle" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    var template = [_]pkcs.CK_ATTRIBUTE{.{ .type = pkcs.CKA_CLASS, .ulValueLen = 7 }};
    const result = p11_object_management.getAttributeValue(&testing_state, id, 0x1, &template, template.len);
    try std.testing.expectError(error.ObjectHandleInvalid, result);
    try std.testing.expectEqual(7, template[0].ulValueLen);
}

test "getAttributeValue buffer too small" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    var buffer: [4]u8 = @splat(0xaa);
    var template = [_]pkcs.CK_ATTRIBUTE{
        .{ .type = pkcs.CKA_MODULUS, .pValue = &buffer, .ulValueLen = buffer.len },
    };

    const result = p11_object_management.getAttributeValue(&testing_state, id, test_helpers.public_key_handle, &template, template.len);
    try std.testing.expectError(error.BufferTooSmall, result);

    // The length must be CK_UNAVAILABLE_INFORMATION, not the required size.
    try std.testing.expectEqual(pkcs.CK_UNAVAILABLE_INFORMATION, template[0].ulValueLen);

    // The buffer must not be written to.
    try std.testing.expectEqualSlices(u8, &@as([4]u8, @splat(0xaa)), &buffer);
}

test "getAttributeValue buffer one byte too small" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    var buffer: [@sizeOf(pkcs.CK_ULONG)]u8 = undefined;
    var template = [_]pkcs.CK_ATTRIBUTE{
        .{ .type = pkcs.CKA_CLASS, .pValue = &buffer, .ulValueLen = buffer.len - 1 },
    };

    const result = p11_object_management.getAttributeValue(&testing_state, id, test_helpers.public_key_handle, &template, template.len);
    try std.testing.expectError(error.BufferTooSmall, result);
    try std.testing.expectEqual(pkcs.CK_UNAVAILABLE_INFORMATION, template[0].ulValueLen);
}

test "getAttributeValue exact buffer size" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    var buffer: [@sizeOf(pkcs.CK_ULONG)]u8 = undefined;
    var template = [_]pkcs.CK_ATTRIBUTE{
        .{ .type = pkcs.CKA_CLASS, .pValue = &buffer, .ulValueLen = buffer.len },
    };

    try p11_object_management.getAttributeValue(&testing_state, id, test_helpers.public_key_handle, &template, template.len);

    try std.testing.expectEqual(@sizeOf(pkcs.CK_ULONG), template[0].ulValueLen);
    try std.testing.expectEqual(pkcs.CKO_PUBLIC_KEY, std.mem.bytesToValue(pkcs.CK_ULONG, &buffer));
}

test "getAttributeValue buffer larger than needed" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    var buffer: [KeyPair.max_size]u8 = undefined;
    var template = [_]pkcs.CK_ATTRIBUTE{
        .{ .type = pkcs.CKA_MODULUS, .pValue = &buffer, .ulValueLen = buffer.len },
    };

    try p11_object_management.getAttributeValue(&testing_state, id, test_helpers.public_key_handle, &template, template.len);

    // Length is set to the exact length of the attribute.
    try std.testing.expectEqual(key_pair.modulus.len, template[0].ulValueLen);
    try std.testing.expectEqualSlices(u8, key_pair.modulus, buffer[0..template[0].ulValueLen]);
}

test "getAttributeValue null value returns length" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    // ulValueLen is deliberately too small, but it must be ignored when pValue is null.
    var template = [_]pkcs.CK_ATTRIBUTE{
        .{ .type = pkcs.CKA_MODULUS, .pValue = null, .ulValueLen = 0 },
    };

    try p11_object_management.getAttributeValue(&testing_state, id, test_helpers.public_key_handle, &template, template.len);
    try std.testing.expectEqual(key_pair.modulus.len, template[0].ulValueLen);
}

test "getAttributeValue buffer too small does not stop processing" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    var small_buffer: [1]u8 = undefined;
    var class_buffer: [@sizeOf(pkcs.CK_ULONG)]u8 = undefined;
    var template = [_]pkcs.CK_ATTRIBUTE{
        .{ .type = pkcs.CKA_MODULUS, .pValue = &small_buffer, .ulValueLen = small_buffer.len },
        .{ .type = pkcs.CKA_CLASS, .pValue = &class_buffer, .ulValueLen = class_buffer.len },
        .{ .type = pkcs.CKA_MODULUS, .pValue = null, .ulValueLen = 0 },
    };

    const result = p11_object_management.getAttributeValue(&testing_state, id, test_helpers.public_key_handle, &template, template.len);
    try std.testing.expectError(error.BufferTooSmall, result);

    // Attributes after the failing one must still be processed.
    try std.testing.expectEqual(pkcs.CK_UNAVAILABLE_INFORMATION, template[0].ulValueLen);
    try std.testing.expectEqual(@sizeOf(pkcs.CK_ULONG), template[1].ulValueLen);
    try std.testing.expectEqual(pkcs.CKO_PUBLIC_KEY, std.mem.bytesToValue(pkcs.CK_ULONG, &class_buffer));
    try std.testing.expectEqual(key_pair.modulus.len, template[2].ulValueLen);
}

test "getAttributeValue buffer too small and invalid attribute" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    var small_buffer: [1]u8 = undefined;
    var template = [_]pkcs.CK_ATTRIBUTE{
        .{ .type = pkcs.CKA_MODULUS, .pValue = &small_buffer, .ulValueLen = small_buffer.len },
        .{ .type = pkcs.CKA_VALUE, .pValue = null, .ulValueLen = 0 },
    };

    // Both error codes are applicable, the module reports the invalid attribute type.
    const result = p11_object_management.getAttributeValue(&testing_state, id, test_helpers.public_key_handle, &template, template.len);
    try std.testing.expectError(error.AttributeTypeInvalid, result);

    // Each attribute is still marked individually.
    try std.testing.expectEqual(pkcs.CK_UNAVAILABLE_INFORMATION, template[0].ulValueLen);
    try std.testing.expectEqual(pkcs.CK_UNAVAILABLE_INFORMATION, template[1].ulValueLen);
}

test "getAttributeValue private object requires login" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    var template = [_]pkcs.CK_ATTRIBUTE{.{ .type = pkcs.CKA_CLASS, .ulValueLen = 7 }};
    const result = p11_object_management.getAttributeValue(&testing_state, id, test_helpers.private_key_handle, &template, template.len);
    try std.testing.expectError(error.ObjectHandleInvalid, result);
    try std.testing.expectEqual(7, template[0].ulValueLen);
}

test "getAttributeValue private key" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    try test_helpers.login(&testing_state.reader_repository);

    var class_buffer: [@sizeOf(pkcs.CK_ULONG)]u8 = undefined;
    var modulus_buffer: [KeyPair.max_size]u8 = undefined;
    var template = [_]pkcs.CK_ATTRIBUTE{
        .{ .type = pkcs.CKA_CLASS, .pValue = &class_buffer, .ulValueLen = class_buffer.len },
        .{ .type = pkcs.CKA_MODULUS, .pValue = &modulus_buffer, .ulValueLen = modulus_buffer.len },
    };

    try p11_object_management.getAttributeValue(&testing_state, id, test_helpers.private_key_handle, &template, template.len);

    try std.testing.expectEqual(pkcs.CKO_PRIVATE_KEY, std.mem.bytesToValue(pkcs.CK_ULONG, &class_buffer));
    try std.testing.expectEqualSlices(u8, key_pair.modulus, modulus_buffer[0..template[1].ulValueLen]);
}

test "getAttributeValue multiple attributes" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    var class_buffer: [@sizeOf(pkcs.CK_ULONG)]u8 = undefined;
    var exponent_buffer: [KeyPair.max_size]u8 = undefined;
    var template = [_]pkcs.CK_ATTRIBUTE{
        .{ .type = pkcs.CKA_CLASS, .pValue = &class_buffer, .ulValueLen = class_buffer.len },
        .{ .type = pkcs.CKA_MODULUS, .pValue = null },
        .{ .type = pkcs.CKA_PUBLIC_EXPONENT, .pValue = &exponent_buffer, .ulValueLen = exponent_buffer.len },
    };

    try p11_object_management.getAttributeValue(&testing_state, id, test_helpers.public_key_handle, &template, template.len);

    try std.testing.expectEqual(@sizeOf(pkcs.CK_ULONG), template[0].ulValueLen);
    try std.testing.expectEqual(pkcs.CKO_PUBLIC_KEY, std.mem.bytesToValue(pkcs.CK_ULONG, &class_buffer));
    try std.testing.expectEqual(key_pair.modulus.len, template[1].ulValueLen);
    try std.testing.expectEqualSlices(u8, key_pair.public_exponent, exponent_buffer[0..template[2].ulValueLen]);
}

test "getAttributeValue invalid attribute type" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    var buffer: [16]u8 = undefined;

    // The same result is expected whether the caller asks for the length or for the value.
    var template = [_]pkcs.CK_ATTRIBUTE{
        .{ .type = pkcs.CKA_VALUE, .pValue = null, .ulValueLen = 0 },
        .{ .type = pkcs.CKA_VALUE, .pValue = &buffer, .ulValueLen = buffer.len },
        .{ .type = pkcs.CKA_VENDOR_DEFINED + 1, .pValue = &buffer, .ulValueLen = buffer.len },
    };

    const result = p11_object_management.getAttributeValue(&testing_state, id, test_helpers.public_key_handle, &template, template.len);
    try std.testing.expectError(error.AttributeTypeInvalid, result);

    for (template) |attribute|
        try std.testing.expectEqual(pkcs.CK_UNAVAILABLE_INFORMATION, attribute.ulValueLen);
}

test "getAttributeValue invalid attribute type does not stop processing" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    var class_buffer: [@sizeOf(pkcs.CK_ULONG)]u8 = undefined;
    var template = [_]pkcs.CK_ATTRIBUTE{
        .{ .type = pkcs.CKA_VALUE },
        .{ .type = pkcs.CKA_CLASS, .pValue = &class_buffer, .ulValueLen = class_buffer.len },
    };

    const result = p11_object_management.getAttributeValue(&testing_state, id, test_helpers.public_key_handle, &template, template.len);
    try std.testing.expectError(error.AttributeTypeInvalid, result);

    try std.testing.expectEqual(pkcs.CK_UNAVAILABLE_INFORMATION, template[0].ulValueLen);
    try std.testing.expectEqual(@sizeOf(pkcs.CK_ULONG), template[1].ulValueLen);
    try std.testing.expectEqual(pkcs.CKO_PUBLIC_KEY, std.mem.bytesToValue(pkcs.CK_ULONG, &class_buffer));
}

// Object search

fn searchAttribute(attribute_type: pkcs.CK_ATTRIBUTE_TYPE, value: []const u8) pkcs.CK_ATTRIBUTE {
    return .{
        .type = attribute_type,
        .pValue = if (value.len == 0) null else @constCast(value.ptr),
        .ulValueLen = @intCast(value.len),
    };
}

const class_public_key: pkcs.CK_OBJECT_CLASS = pkcs.CKO_PUBLIC_KEY;
const class_private_key: pkcs.CK_OBJECT_CLASS = pkcs.CKO_PRIVATE_KEY;

test "findObjectsInit cryptoki initialization" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    try std.testing.expectError(error.CryptokiNotInitialized, p11_object_management.findObjectsInit(&testing_state, 0, null, 0));
}

test "findObjectsInit invalid session handle" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;

    try std.testing.expectError(error.SessionHandleInvalid, p11_object_management.findObjectsInit(&testing_state, 42, null, 0));
}

test "findObjectsInit does not require login" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSession(&testing_state);

    try p11_object_management.findObjectsInit(&testing_state, id, null, 0);
    try test_helpers.expectOperation(&testing_state, id, .search);
}

test "findObjectsInit operation active" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSession(&testing_state);

    try p11_object_management.findObjectsInit(&testing_state, id, null, 0);
    try std.testing.expectError(error.OperationActive, p11_object_management.findObjectsInit(&testing_state, id, null, 0));

    // The first search is still active.
    try test_helpers.expectOperation(&testing_state, id, .search);
}

test "findObjectsInit bad arguments" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSession(&testing_state);

    // Non-zero count without a template
    try std.testing.expectError(error.ArgumentsBad, p11_object_management.findObjectsInit(&testing_state, id, null, 1));
    try test_helpers.expectOperation(&testing_state, id, .none);

    // Attribute claims a value, but has no buffer
    var template = [_]pkcs.CK_ATTRIBUTE{.{ .type = pkcs.CKA_ID, .pValue = null, .ulValueLen = 4 }};
    try std.testing.expectError(error.ArgumentsBad, p11_object_management.findObjectsInit(&testing_state, id, &template, template.len));
    try test_helpers.expectOperation(&testing_state, id, .none);
}

test "findObjectsInit with template and zero count" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSession(&testing_state);

    // Template is ignored when the count is zero.
    var template = [_]pkcs.CK_ATTRIBUTE{searchAttribute(pkcs.CKA_CLASS, std.mem.asBytes(&class_private_key))};
    try p11_object_management.findObjectsInit(&testing_state, id, &template, 0);
    try test_helpers.expectOperation(&testing_state, id, .search);
}

test "findObjectsInit copies template" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    var class = class_public_key;
    var template = [_]pkcs.CK_ATTRIBUTE{searchAttribute(pkcs.CKA_CLASS, std.mem.asBytes(&class))};
    try p11_object_management.findObjectsInit(&testing_state, id, &template, template.len);

    // The caller may reuse its memory after FindObjectsInit returns.
    class = class_private_key;

    var handles: [4]pkcs.CK_OBJECT_HANDLE = undefined;
    var count: pkcs.CK_ULONG = 0;
    try p11_object_management.findObjects(&testing_state, id, &handles, handles.len, &count);

    try std.testing.expectEqualSlices(pkcs.CK_OBJECT_HANDLE, &.{test_helpers.public_key_handle}, handles[0..count]);
}

test "findObjects cryptoki initialization" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    try std.testing.expectError(error.CryptokiNotInitialized, p11_object_management.findObjects(&testing_state, 0, null, 0, null));
}

test "findObjects invalid session handle" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;

    var handles: [1]pkcs.CK_OBJECT_HANDLE = undefined;
    var count: pkcs.CK_ULONG = 7;
    try std.testing.expectError(error.SessionHandleInvalid, p11_object_management.findObjects(&testing_state, 42, &handles, handles.len, &count));
    try std.testing.expectEqual(7, count);
}

test "findObjects operation not initialized" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSession(&testing_state);

    var handles: [1]pkcs.CK_OBJECT_HANDLE = undefined;
    var count: pkcs.CK_ULONG = 7;
    try std.testing.expectError(error.OperationNotInitialized, p11_object_management.findObjects(&testing_state, id, &handles, handles.len, &count));
    try std.testing.expectEqual(7, count);
}

test "findObjects bad arguments" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSession(&testing_state);

    try p11_object_management.findObjectsInit(&testing_state, id, null, 0);

    var handles: [1]pkcs.CK_OBJECT_HANDLE = undefined;
    var count: pkcs.CK_ULONG = 0;

    try std.testing.expectError(error.ArgumentsBad, p11_object_management.findObjects(&testing_state, id, null, handles.len, &count));
    try std.testing.expectError(error.ArgumentsBad, p11_object_management.findObjects(&testing_state, id, &handles, handles.len, null));

    // A failed call does not end the search.
    try test_helpers.expectOperation(&testing_state, id, .search);
}

test "findObjects without objects" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSession(&testing_state);

    try p11_object_management.findObjectsInit(&testing_state, id, null, 0);

    var handles: [4]pkcs.CK_OBJECT_HANDLE = undefined;
    var count: pkcs.CK_ULONG = 7;
    try p11_object_management.findObjects(&testing_state, id, &handles, handles.len, &count);
    try std.testing.expectEqual(0, count);
}

test "findObjects empty template when logged out" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    try p11_object_management.findObjectsInit(&testing_state, id, null, 0);

    var handles: [4]pkcs.CK_OBJECT_HANDLE = undefined;
    var count: pkcs.CK_ULONG = 0;
    try p11_object_management.findObjects(&testing_state, id, &handles, handles.len, &count);

    try std.testing.expectEqualSlices(pkcs.CK_OBJECT_HANDLE, &.{test_helpers.public_key_handle}, handles[0..count]);
}

test "findObjects empty template when logged in" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    try test_helpers.login(&testing_state.reader_repository);

    try p11_object_management.findObjectsInit(&testing_state, id, null, 0);

    var handles: [4]pkcs.CK_OBJECT_HANDLE = undefined;
    var count: pkcs.CK_ULONG = 0;
    try p11_object_management.findObjects(&testing_state, id, &handles, handles.len, &count);

    try std.testing.expectEqualSlices(
        pkcs.CK_OBJECT_HANDLE,
        &.{ test_helpers.public_key_handle, test_helpers.private_key_handle },
        handles[0..count],
    );
}

test "findObjects by class" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    try test_helpers.login(&testing_state.reader_repository);

    var handles: [4]pkcs.CK_OBJECT_HANDLE = undefined;
    var count: pkcs.CK_ULONG = 0;

    {
        var template = [_]pkcs.CK_ATTRIBUTE{searchAttribute(pkcs.CKA_CLASS, std.mem.asBytes(&class_public_key))};
        try p11_object_management.findObjectsInit(&testing_state, id, &template, template.len);
        try p11_object_management.findObjects(&testing_state, id, &handles, handles.len, &count);
        try p11_object_management.findObjectsFinal(&testing_state, id);

        try std.testing.expectEqualSlices(pkcs.CK_OBJECT_HANDLE, &.{test_helpers.public_key_handle}, handles[0..count]);
    }

    {
        var template = [_]pkcs.CK_ATTRIBUTE{searchAttribute(pkcs.CKA_CLASS, std.mem.asBytes(&class_private_key))};
        try p11_object_management.findObjectsInit(&testing_state, id, &template, template.len);
        try p11_object_management.findObjects(&testing_state, id, &handles, handles.len, &count);
        try p11_object_management.findObjectsFinal(&testing_state, id);

        try std.testing.expectEqualSlices(pkcs.CK_OBJECT_HANDLE, &.{test_helpers.private_key_handle}, handles[0..count]);
    }
}

test "findObjects private key by class when logged out" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    var template = [_]pkcs.CK_ATTRIBUTE{searchAttribute(pkcs.CKA_CLASS, std.mem.asBytes(&class_private_key))};
    try p11_object_management.findObjectsInit(&testing_state, id, &template, template.len);

    var handles: [4]pkcs.CK_OBJECT_HANDLE = undefined;
    var count: pkcs.CK_ULONG = 7;
    try p11_object_management.findObjects(&testing_state, id, &handles, handles.len, &count);

    try std.testing.expectEqual(0, count);
}

test "findObjects by modulus" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    try test_helpers.login(&testing_state.reader_repository);

    var template = [_]pkcs.CK_ATTRIBUTE{searchAttribute(pkcs.CKA_MODULUS, key_pair.modulus)};
    try p11_object_management.findObjectsInit(&testing_state, id, &template, template.len);

    var handles: [4]pkcs.CK_OBJECT_HANDLE = undefined;
    var count: pkcs.CK_ULONG = 0;
    try p11_object_management.findObjects(&testing_state, id, &handles, handles.len, &count);

    // Both halves of the pair share the modulus.
    try std.testing.expectEqualSlices(
        pkcs.CK_OBJECT_HANDLE,
        &.{ test_helpers.public_key_handle, test_helpers.private_key_handle },
        handles[0..count],
    );
}

test "findObjects does not match different modulus" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    try test_helpers.login(&testing_state.reader_repository);

    var modulus = try std.testing.allocator.dupe(u8, key_pair.modulus);
    defer std.testing.allocator.free(modulus);
    modulus[modulus.len - 1] ^= 0x01;

    var template = [_]pkcs.CK_ATTRIBUTE{searchAttribute(pkcs.CKA_MODULUS, modulus)};
    try p11_object_management.findObjectsInit(&testing_state, id, &template, template.len);

    var handles: [4]pkcs.CK_OBJECT_HANDLE = undefined;
    var count: pkcs.CK_ULONG = 7;
    try p11_object_management.findObjects(&testing_state, id, &handles, handles.len, &count);

    try std.testing.expectEqual(0, count);
}

test "findObjects template must match every attribute" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    try test_helpers.login(&testing_state.reader_repository);

    var handles: [4]pkcs.CK_OBJECT_HANDLE = undefined;
    var count: pkcs.CK_ULONG = 0;

    {
        var template = [_]pkcs.CK_ATTRIBUTE{
            searchAttribute(pkcs.CKA_MODULUS, key_pair.modulus),
            searchAttribute(pkcs.CKA_CLASS, std.mem.asBytes(&class_private_key)),
        };
        try p11_object_management.findObjectsInit(&testing_state, id, &template, template.len);
        try p11_object_management.findObjects(&testing_state, id, &handles, handles.len, &count);
        try p11_object_management.findObjectsFinal(&testing_state, id);

        try std.testing.expectEqualSlices(pkcs.CK_OBJECT_HANDLE, &.{test_helpers.private_key_handle}, handles[0..count]);
    }

    {
        // The class contradicts the modulus
        var template = [_]pkcs.CK_ATTRIBUTE{
            searchAttribute(pkcs.CKA_MODULUS, key_pair.modulus),
            searchAttribute(pkcs.CKA_CLASS, std.mem.asBytes(&pkcs.CKO_CERTIFICATE)),
        };
        try p11_object_management.findObjectsInit(&testing_state, id, &template, template.len);
        try p11_object_management.findObjects(&testing_state, id, &handles, handles.len, &count);
        try p11_object_management.findObjectsFinal(&testing_state, id);

        try std.testing.expectEqual(0, count);
    }
}

test "findObjects unknown attribute matches nothing" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    try test_helpers.login(&testing_state.reader_repository);

    var template = [_]pkcs.CK_ATTRIBUTE{searchAttribute(pkcs.CKA_VENDOR_DEFINED + 1, &.{ 0x01, 0x02 })};
    try p11_object_management.findObjectsInit(&testing_state, id, &template, template.len);

    var handles: [4]pkcs.CK_OBJECT_HANDLE = undefined;
    var count: pkcs.CK_ULONG = 7;
    try p11_object_management.findObjects(&testing_state, id, &handles, handles.len, &count);

    try std.testing.expectEqual(0, count);
}

test "findObjects in batches" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    try test_helpers.login(&testing_state.reader_repository);

    try p11_object_management.findObjectsInit(&testing_state, id, null, 0);

    var handles: [1]pkcs.CK_OBJECT_HANDLE = undefined;
    var count: pkcs.CK_ULONG = 0;

    try p11_object_management.findObjects(&testing_state, id, &handles, handles.len, &count);
    try std.testing.expectEqual(1, count);
    try std.testing.expectEqual(test_helpers.public_key_handle, handles[0]);

    try p11_object_management.findObjects(&testing_state, id, &handles, handles.len, &count);
    try std.testing.expectEqual(1, count);
    try std.testing.expectEqual(test_helpers.private_key_handle, handles[0]);

    // Search is exhausted
    try p11_object_management.findObjects(&testing_state, id, &handles, handles.len, &count);
    try std.testing.expectEqual(0, count);

    try p11_object_management.findObjects(&testing_state, id, &handles, handles.len, &count);
    try std.testing.expectEqual(0, count);
}

test "findObjects with zero maximum count" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    try p11_object_management.findObjectsInit(&testing_state, id, null, 0);

    var handles: [1]pkcs.CK_OBJECT_HANDLE = .{0};
    var count: pkcs.CK_ULONG = 7;
    try p11_object_management.findObjects(&testing_state, id, &handles, 0, &count);
    try std.testing.expectEqual(0, count);
    try std.testing.expectEqual(0, handles[0]);

    // Nothing was consumed.
    try p11_object_management.findObjects(&testing_state, id, &handles, handles.len, &count);
    try std.testing.expectEqual(1, count);
    try std.testing.expectEqual(test_helpers.public_key_handle, handles[0]);
}

test "findObjectsFinal cryptoki initialization" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    try std.testing.expectError(error.CryptokiNotInitialized, p11_object_management.findObjectsFinal(&testing_state, 0));
}

test "findObjectsFinal invalid session handle" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;

    try std.testing.expectError(error.SessionHandleInvalid, p11_object_management.findObjectsFinal(&testing_state, 42));
}

test "findObjectsFinal operation not initialized" {
    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSession(&testing_state);

    try std.testing.expectError(error.OperationNotInitialized, p11_object_management.findObjectsFinal(&testing_state, id));
}

test "findObjectsFinal ends the search" {
    var key_pair = try test_helpers.loadKeyPair(test_helpers.key_files[0]);
    defer key_pair.deinit();

    var testing_state = test_helpers.newTestingState(HealthyCard);
    defer test_helpers.deinitTestingState(&testing_state);

    testing_state.initialized = true;
    const id = try test_helpers.addNewSessionWithCard(&testing_state, HealthyCard{ .key_pair = &key_pair }, &key_pair);

    var template = [_]pkcs.CK_ATTRIBUTE{searchAttribute(pkcs.CKA_CLASS, std.mem.asBytes(&class_public_key))};
    try p11_object_management.findObjectsInit(&testing_state, id, &template, template.len);
    try p11_object_management.findObjectsFinal(&testing_state, id);

    try test_helpers.expectOperation(&testing_state, id, .none);

    var handles: [1]pkcs.CK_OBJECT_HANDLE = undefined;
    var count: pkcs.CK_ULONG = 7;
    try std.testing.expectError(error.OperationNotInitialized, p11_object_management.findObjects(&testing_state, id, &handles, handles.len, &count));
    try std.testing.expectError(error.OperationNotInitialized, p11_object_management.findObjectsFinal(&testing_state, id));

    // A new search can be started and starts from the beginning.
    try p11_object_management.findObjectsInit(&testing_state, id, &template, template.len);
    try p11_object_management.findObjects(&testing_state, id, &handles, handles.len, &count);
    try std.testing.expectEqual(1, count);
    try std.testing.expectEqual(test_helpers.public_key_handle, handles[0]);
}
