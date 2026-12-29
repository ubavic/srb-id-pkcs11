const pcsc = @import("pcsc");
const std = @import("std");

const atr = @import("atr.zig");
const Card = @import("Card.zig");

const slot_description_length = 64;

pub const UserType = enum {
    None,
    User,
    SecurityOfficer,
};

pub const ReaderState = struct {
    name: [:0]const u8,
    active: bool,
    card_present: bool,
    recognized: bool,
    token_label: [32]u8 = undefined,
    token_serial_number: [16]u8 = undefined,
    user_type: UserType,

    pub fn refreshCardPresent(
        self: *ReaderState,
        allocator: std.mem.Allocator,
        smart_card_client: *pcsc.Client,
    ) !void {
        @memset(&self.*.token_label, 0x20);
        @memset(&self.*.token_serial_number, 0x20);

        const card = smart_card_client.connect(self.name.ptr, .SHARED, .ANY) catch |err| {
            switch (err) {
                pcsc.Err.NoSmartCard, pcsc.Err.RemovedCard => {
                    self.card_present = false;
                    return;
                },
                pcsc.Err.UnpoweredCard, pcsc.Err.UnresponsiveCard, pcsc.Err.ReaderUnavailable => return error.DeviceError,
                else => return error.GeneralError,
            }
        };

        defer card.disconnect(.LEAVE) catch {};

        self.card_present = true;

        const card_state = card.state() catch
            return error.GeneralError;

        self.recognized = atr.validATR(card_state.atr.buf[0..card_state.atr.len]);

        if (!self.recognized)
            return;

        var idCard = Card{ .smart_card = card };
        const token_info = idCard.readTokenInfo(allocator) catch {
            self.recognized = false;
            return;
        };

        self.*.token_label = token_info.token_label;
        self.*.token_serial_number = token_info.token_serial_number;
    }

    pub fn writeShortName(self: *const ReaderState) [slot_description_length]u8 {
        var buffer: [slot_description_length]u8 = @splat(' ');

        var open_index = std.mem.findScalar(u8, self.name, '[');
        var close_index = std.mem.findScalar(u8, self.name, ']');

        if (open_index == null or close_index == null or open_index.? > close_index.?) {
            const len = @min(self.name.len, slot_description_length - 1);
            @memcpy(buffer[0..len], self.name[0..len]);
            return buffer;
        }

        if (open_index.? >= slot_description_length - 1) {
            const len = @min(open_index.?, slot_description_length - 1);
            @memcpy(buffer[0..len], self.name[0..len]);
            return buffer;
        }

        while (open_index.? > 0) {
            if (self.name[open_index.? - 1] == ' ')
                open_index.? -= 1
            else
                break;
        }

        @memcpy(buffer[0..open_index.?], self.name[0..open_index.?]);

        while (close_index.? < self.name.len) {
            if (self.name[close_index.?] == ' ')
                close_index.? += 1
            else if (self.name[close_index.?] == ']')
                close_index.? += 1
            else
                break;
        }

        if (open_index.? > 0)
            open_index.? += 1;

        const len = @min(self.name.len - close_index.?, buffer.len - 1 - open_index.?);

        @memcpy(buffer[open_index.? .. open_index.? + len], self.name[close_index.? .. close_index.? + len]);

        return buffer;
    }
};
