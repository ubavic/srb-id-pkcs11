const std = @import("std");
const pcsc = @import("pcsc");

const ReaderRepository = @import("smart-card/ReaderRepository.zig");
const SessionRepository = @import("session/SessionRepository.zig").SessionRepository;

pub fn ModuleState(comptime Card: type) type {
    return struct {
        initialized: bool,
        allocator: std.mem.Allocator,
        lock: std.Io.RwLock = std.Io.RwLock.init,
        io: std.Io = std.Io.Threaded.global_single_threaded.io(),
        smart_card_client: pcsc.Client = undefined,
        session_repository: SessionRepository(Card) = undefined,
        reader_repository: ReaderRepository = undefined,

        // Does not release smart card client!
        pub fn deinit(self: *@This()) void {
            var it = self.session_repository.sessions.valueIterator();
            while (it.next()) |session|
                session.closeSession() catch {};

            self.session_repository.sessions.deinit();
            self.reader_repository.deinit(self.io);
            self.initialized = false;
        }
    };
}
