const pcsc = @import("pcsc");
const pkcs = @import("pkcs");
const std = @import("std");

const ReaderState = @import("reader.zig").ReaderState;
const UserType = @import("reader.zig").UserType;

const ReaderRepository = @This();

lock: std.Io.RwLock,
allocator: std.mem.Allocator,
reader_states: std.AutoHashMap(pkcs.CK_SLOT_ID, ReaderState),
next_reader_id: pkcs.CK_SLOT_ID,
// Only is used to to enable that `C_GetSlotList` returns list
// on the first call if it called with non NULL slot_list
scanned: bool,

pub fn init(allocator: std.mem.Allocator) ReaderRepository {
    return .{
        .lock = .init,
        .allocator = allocator,
        .reader_states = .init(allocator),
        .next_reader_id = 1,
        .scanned = false,
    };
}

pub fn get(self: *ReaderRepository, io: std.Io, slot_id: pkcs.CK_SLOT_ID) !ReaderState {
    self.lock.lockSharedUncancelable(io);
    defer self.lock.unlockShared(io);

    return self.reader_states.get(slot_id) orelse
        return error.SlotIdInvalid;
}

pub fn refresh(self: *ReaderRepository, io: std.Io, slot_id: pkcs.CK_SLOT_ID, smart_card_client: *pcsc.Client) !ReaderState {
    self.lock.lockUncancelable(io);
    defer self.lock.unlock(io);

    var reader_state = self.reader_states.getPtr(slot_id) orelse
        return error.SlotIdInvalid;

    if (!reader_state.active)
        return error.SlotIdInvalid;

    try reader_state.refreshCardPresent(self.allocator, smart_card_client);

    return reader_state.*;
}

pub fn addIfNotExists(self: *ReaderRepository, io: std.Io, reader_name: [*:0]const u8) std.mem.Allocator.Error!void {
    self.lock.lockUncancelable(io);
    defer self.lock.unlock(io);

    return self.addIfNotExistsLockFree(reader_name);
}

fn addIfNotExistsLockFree(self: *ReaderRepository, reader_name: [*:0]const u8) std.mem.Allocator.Error!void {
    const reader_name_slice = std.mem.sliceTo(reader_name, 0);

    var iter = self.reader_states.iterator();
    while (iter.next()) |entry| {
        if (std.mem.eql(u8, entry.value_ptr.name, reader_name_slice)) {
            entry.value_ptr.*.active = true;
            return;
        }
    }

    const allocated_name = try self.allocator.allocSentinel(u8, reader_name_slice.len, 0);

    @memcpy(allocated_name, reader_name_slice);
    try self.reader_states.put(
        self.next_reader_id,
        ReaderState{
            .name = allocated_name,
            .active = true,
            .card_present = false,
            .recognized = false,
            .user_type = UserType.None,
        },
    );

    self.next_reader_id += 1;
}

pub fn refreshStatuses(self: *ReaderRepository, io: std.Io, smart_card_client: *pcsc.Client) !void {
    self.lock.lockUncancelable(io);
    defer self.lock.unlock(io);

    var reader_names_buf: [pcsc.max_readers * pcsc.max_reader_name_len]u8 = undefined;

    var readers_name_iterator = smart_card_client.readerNamesBuf(&reader_names_buf) catch |err|
        return switch (err) {
            pcsc.Err.InsufficientBuffer, pcsc.Err.NoMemory => error.HostMemory,
            else => error.GeneralError,
        };

    var it = self.reader_states.iterator();
    while (it.next()) |entry| {
        entry.value_ptr.*.active = false;
        entry.value_ptr.*.card_present = false;
    }

    while (readers_name_iterator.next()) |reader_name| {
        self.addIfNotExistsLockFree(reader_name) catch
            return error.GeneralError;
    }

    var reader_iterator = self.reader_states.iterator();
    while (reader_iterator.next()) |reader_state_entry| {
        if (!reader_state_entry.value_ptr.active)
            continue;

        reader_state_entry.value_ptr.*.refreshCardPresent(self.allocator, smart_card_client) catch {
            reader_state_entry.value_ptr.*.card_present = false;
        };
    }

    self.scanned = true;
}

const SlotList = struct {
    elements: [pcsc.max_readers]pkcs.CK_SLOT_ID,
    count: u8,
};

pub fn listSlots(self: *ReaderRepository, io: std.Io, only_with_token: bool) !SlotList {
    self.lock.lockSharedUncancelable(io);
    defer self.lock.unlockShared(io);

    var slot_list = SlotList{
        .elements = @splat(0),
        .count = 0,
    };

    var iter = self.reader_states.iterator();
    while (iter.next()) |entry| {
        if (!entry.value_ptr.*.active)
            continue;

        if (only_with_token and !entry.value_ptr.*.card_present)
            continue;

        if (slot_list.count >= slot_list.elements.len)
            return error.GeneralError;

        slot_list.elements[slot_list.count] = entry.key_ptr.*;
        slot_list.count += 1;
    }

    return slot_list;
}

pub fn setUserType(self: *ReaderRepository, io: std.Io, slot_id: pkcs.CK_SLOT_ID, user_type: UserType) void {
    self.lock.lockUncancelable(io);
    defer self.lock.unlock(io);

    const reader_entry = self.reader_states.getPtr(slot_id) orelse
        return;

    reader_entry.user_type = user_type;
}

pub fn getUserType(self: *ReaderRepository, io: std.Io, slot_id: pkcs.CK_SLOT_ID) UserType {
    self.lock.lockSharedUncancelable(io);
    defer self.lock.unlockShared(io);

    const reader_entry = self.reader_states.get(slot_id) orelse
        return UserType.None;

    return reader_entry.user_type;
}

pub fn deinit(self: *ReaderRepository, io: std.Io) void {
    self.lock.lockUncancelable(io);
    defer self.lock.unlock(io);

    var it = self.reader_states.valueIterator();
    while (it.next()) |reader_state|
        self.allocator.free(reader_state.name);

    self.reader_states.deinit();

    self.scanned = false;
    self.next_reader_id = 1;
}
