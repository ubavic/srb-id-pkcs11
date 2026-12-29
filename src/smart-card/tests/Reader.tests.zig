const std = @import("std");

const ReaderState = @import("../reader.zig").ReaderState;

test "write reader short name" {
    const zeros: [64]u8 = @splat(0x20);

    const test_cases = [_]struct {
        name: [:0]const u8,
        expected: []const u8,
    }{
        .{ .name = "", .expected = "" },
        .{ .name = "reader0", .expected = "reader0" },
        .{ .name = "reader1 ABC", .expected = "reader1 ABC" },
        .{ .name = "reader2 ABC [XYZ]", .expected = "reader2 ABC" },
        .{ .name = "[XYZ] reader3", .expected = "reader3" },
        .{ .name = "reader4 ABC - 123 [XYZ] model", .expected = "reader4 ABC - 123 model" },
        .{ .name = "123456789012345678901234567890[23456789]ABCDEFGHIJABCDEFGHIJ321", .expected = "123456789012345678901234567890 ABCDEFGHIJABCDEFGHIJ321" },
        .{ .name = "123456789012345678901234567890[23456789]ABCDEFGHIJABCDEFGHIJABCDEFGHIJ1234567890", .expected = "123456789012345678901234567890 ABCDEFGHIJABCDEFGHIJABCDEFGHIJ12" },
        .{ .name = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABC[serial]XYZ", .expected = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABC" },
        .{ .name = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABC [serial] XYZ", .expected = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABC" },
        .{ .name = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABCDEFG[serial]XYZ", .expected = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABC" },
        .{ .name = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABCDEFG [serial] XYZ", .expected = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABC" },
    };

    for (test_cases) |tc| {
        const reader_state = ReaderState{
            .active = true,
            .card_present = true,
            .recognized = true,
            .user_type = .User,
            .name = tc.name,
        };

        const output = reader_state.writeShortName();
        const min = @min(tc.expected.len, output.len);
        try std.testing.expectEqualSlices(u8, tc.expected[0..min], output[0..min]);
        try std.testing.expectEqualSlices(u8, zeros[min..], output[min..]);
        try std.testing.expect(!std.mem.containsAtLeastScalar(u8, &output, 0x00, 1));
    }
}
