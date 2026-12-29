const pcsc = @import("pcsc");
const pkcs = @import("pkcs");
const std = @import("std");

const ReaderRepository = @import("../ReaderRepository.zig");
const UserType = @import("../reader.zig").UserType;

fn expectSlots(repo: *ReaderRepository, only_with_token: bool, expected: []const pkcs.CK_SLOT_ID) !void {
    var slots = try repo.listSlots(std.testing.io, only_with_token);
    const actual = slots.elements[0..slots.count];
    std.mem.sort(pkcs.CK_SLOT_ID, actual, {}, std.sort.asc(pkcs.CK_SLOT_ID));
    try std.testing.expectEqualSlices(pkcs.CK_SLOT_ID, expected, actual);
}

fn addReaders(repo: *ReaderRepository, count: usize) !void {
    var buffer: [32]u8 = undefined;
    for (0..count) |i|
        try repo.addIfNotExists(std.testing.io, try std.fmt.bufPrintSentinel(&buffer, "reader{d}", .{i}, 0));
}

test "init and deinit readers" {
    var repo = ReaderRepository.init(std.testing.allocator);
    try std.testing.expectEqual(1, repo.next_reader_id);

    try repo.addIfNotExists(std.testing.io, "reader1");
    try repo.addIfNotExists(std.testing.io, "reader2");
    try std.testing.expectEqual(3, repo.next_reader_id);
    repo.scanned = true;

    repo.deinit(std.testing.io);
    try std.testing.expectEqual(1, repo.next_reader_id);
    try std.testing.expect(!repo.scanned);
}

test "add if not exists" {
    var repo = ReaderRepository.init(std.testing.allocator);

    try repo.addIfNotExists(std.testing.io, "reader1");
    try repo.addIfNotExists(std.testing.io, "reader2");
    try repo.addIfNotExists(std.testing.io, "reader2");
    try repo.addIfNotExists(std.testing.io, "reader3");
    try repo.addIfNotExists(std.testing.io, "reader2");

    try std.testing.expectEqual(3, repo.reader_states.count());

    repo.deinit(std.testing.io);
}

test "add if not exists new reader state" {
    var repo = ReaderRepository.init(std.testing.allocator);
    defer repo.deinit(std.testing.io);

    var name = "reader1".*;
    try repo.addIfNotExists(std.testing.io, &name);

    @memset(&name, 'x');

    const reader_state = try repo.get(std.testing.io, 1);
    try std.testing.expectEqualStrings("reader1", reader_state.name);
    try std.testing.expect(reader_state.active);
    try std.testing.expect(!reader_state.card_present);
    try std.testing.expect(!reader_state.recognized);
    try std.testing.expectEqual(UserType.None, reader_state.user_type);
}

test "addIfNotExists reactivates known reader" {
    var repo = ReaderRepository.init(std.testing.allocator);
    defer repo.deinit(std.testing.io);

    try repo.addIfNotExists(std.testing.io, "reader1");
    repo.reader_states.getPtr(1).?.active = false;

    try repo.addIfNotExists(std.testing.io, "reader1");

    try std.testing.expect((try repo.get(std.testing.io, 1)).active);
    try std.testing.expectEqual(1, repo.reader_states.count());
    try std.testing.expectEqual(2, repo.next_reader_id);
}

test "get invalid slot" {
    var repo = ReaderRepository.init(std.testing.allocator);
    defer repo.deinit(std.testing.io);

    try std.testing.expectError(error.SlotIdInvalid, repo.get(std.testing.io, 1));
}

test "get returns a copy" {
    var repo = ReaderRepository.init(std.testing.allocator);
    defer repo.deinit(std.testing.io);

    try repo.addIfNotExists(std.testing.io, "reader1");

    var copy = try repo.get(std.testing.io, 1);
    copy.card_present = true;
    copy.user_type = .User;

    const reader_state = try repo.get(std.testing.io, 1);
    try std.testing.expect(!reader_state.card_present);
    try std.testing.expectEqual(UserType.None, reader_state.user_type);
}

test "refresh invalid slot" {
    var repo = ReaderRepository.init(std.testing.allocator);
    defer repo.deinit(std.testing.io);

    // The client is not used for an unknown slot
    var client: pcsc.Client = undefined;
    try std.testing.expectError(error.SlotIdInvalid, repo.refresh(std.testing.io, 1, &client));
}

test "refresh inactive reader" {
    var repo = ReaderRepository.init(std.testing.allocator);
    defer repo.deinit(std.testing.io);

    try repo.addIfNotExists(std.testing.io, "reader1");
    repo.reader_states.getPtr(1).?.active = false;

    // The client is not used for an inactive reader
    var client: pcsc.Client = undefined;
    try std.testing.expectError(error.SlotIdInvalid, repo.refresh(std.testing.io, 1, &client));
}

test "list slots empty" {
    var repo = ReaderRepository.init(std.testing.allocator);
    defer repo.deinit(std.testing.io);

    try expectSlots(&repo, false, &.{});
    try expectSlots(&repo, true, &.{});
}

test "list slots filters readers" {
    var repo = ReaderRepository.init(std.testing.allocator);
    defer repo.deinit(std.testing.io);

    try addReaders(&repo, 3);
    repo.reader_states.getPtr(2).?.card_present = true;
    // Inactive readers are never listed, even with a token
    repo.reader_states.getPtr(3).?.card_present = true;
    repo.reader_states.getPtr(3).?.active = false;

    try expectSlots(&repo, false, &.{ 1, 2 });
    try expectSlots(&repo, true, &.{2});
}

test "list slots maximum number of readers" {
    var repo = ReaderRepository.init(std.testing.allocator);
    defer repo.deinit(std.testing.io);

    try addReaders(&repo, pcsc.max_readers);
    try std.testing.expectEqual(pcsc.max_readers, (try repo.listSlots(std.testing.io, false)).count);

    try repo.addIfNotExists(std.testing.io, "one reader too many");
    try std.testing.expectError(error.GeneralError, repo.listSlots(std.testing.io, false));
}

test "user type of invalid slot" {
    var repo = ReaderRepository.init(std.testing.allocator);
    defer repo.deinit(std.testing.io);

    repo.setUserType(std.testing.io, 1, UserType.User);

    try std.testing.expectEqual(UserType.None, repo.getUserType(std.testing.io, 1));
    try std.testing.expectEqual(0, repo.reader_states.count());
}

test "set and get user types" {
    var repo = ReaderRepository.init(std.testing.allocator);

    try repo.addIfNotExists(std.testing.io, "reader1");
    try repo.addIfNotExists(std.testing.io, "reader2");

    repo.setUserType(std.testing.io, 1, UserType.SecurityOfficer);
    repo.setUserType(std.testing.io, 2, UserType.User);

    try std.testing.expectEqual(UserType.SecurityOfficer, repo.getUserType(std.testing.io, 1));
    try std.testing.expectEqual(UserType.User, repo.getUserType(std.testing.io, 2));

    repo.setUserType(std.testing.io, 1, UserType.None);
    repo.setUserType(std.testing.io, 2, UserType.None);

    try std.testing.expectEqual(UserType.None, repo.getUserType(std.testing.io, 1));
    try std.testing.expectEqual(UserType.None, repo.getUserType(std.testing.io, 2));

    repo.deinit(std.testing.io);
}
