//! Minimal io.wifid client for Zig 0.17: the whole boundary a GUI needs is a
//! Unix socket, NUL-terminated JSON, and these types.
//!
//! A GUI opens two clients: one calls `monitor` and renders every State it
//! yields; the other sends commands such as `call("io.wifid.Connect", ...)`.

const std = @import("std");
const Io = std.Io;

pub const default_socket = "/run/wifid/io.wifid";

pub const DeviceState = enum { unavailable, disconnected, connecting, authenticating, configuring, connected, disconnecting, failed };
pub const Security = enum { open, wpa2_personal, wpa3_personal, wpa2_wpa3_personal, enterprise, wep, unsupported };

pub const Ipv4 = struct {
    addresses: []const []const u8 = &.{},
    gateway: ?[]const u8 = null,
    dns: []const []const u8 = &.{},
    domains: []const []const u8 = &.{},
    leaseSeconds: ?u64 = null,
};

pub const Device = struct {
    name: []const u8,
    ifindex: u32,
    kind: enum { ethernet, wifi },
    mac: []const u8,
    state: DeviceState,
    reason: ?[]const u8 = null,
    profile: ?[]const u8 = null,
    ssid: ?[]const u8 = null,
    bssid: ?[]const u8 = null,
    frequency: ?u32 = null,
    signal: ?u8 = null,
    security: ?Security = null,
    ipv4: ?Ipv4 = null,
    autoconnect: bool,
};

pub const Network = struct {
    device: []const u8,
    ssid: []const u8,
    security: Security,
    signal: u8,
    frequency: u32,
    accessPoints: u32,
    known: bool,
    connected: bool,
};

pub const State = struct {
    wifiEnabled: bool,
    devices: []const Device,
    networks: []const Network,
    // Profiles are left as JSON here; a full client mirrors io.wifid.Profile.
    profiles: []const std.json.Value,
};

pub const Reply = struct {
    parameters: ?std.json.Value = null,
    continues: bool = false,
    @"error": ?[]const u8 = null,
};

pub const Client = struct {
    stream: Io.net.Stream,
    reader: Io.net.Stream.Reader,
    writer: Io.net.Stream.Writer,
    io: Io,

    /// `rbuf` must hold the largest reply; 1 MiB is ample for the state.
    pub fn connect(io: Io, path: []const u8, rbuf: []u8, wbuf: []u8) !Client {
        const addr = try Io.net.UnixAddress.init(path);
        const stream = try addr.connect(io);
        return .{ .stream = stream, .reader = stream.reader(io, rbuf), .writer = stream.writer(io, wbuf), .io = io };
    }

    pub fn close(c: *Client) void {
        c.stream.close(c.io);
    }

    /// Sends one call. `parameters` is any value std.json can serialize.
    pub fn send(c: *Client, method: []const u8, parameters: anytype, more: bool) !void {
        const w = &c.writer.interface;
        try w.print("{f}", .{std.json.fmt(.{ .method = method, .parameters = parameters, .more = more }, .{})});
        try w.writeByte(0);
        try w.flush();
    }

    /// Reads one reply. The returned bytes are valid until the next read.
    pub fn receive(c: *Client) ![]const u8 {
        return (try c.reader.interface.takeDelimiter(0)) orelse error.EndOfStream;
    }
};

/// Example: `wifid-zig [SOCKET] [monitor]` prints devices and networks.
pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const path = if (args.len > 1) args[1] else default_socket;
    const monitor = args.len > 2 and std.mem.eql(u8, args[2], "monitor");

    const rbuf = try gpa.alloc(u8, 1 << 20);
    defer gpa.free(rbuf);
    var wbuf: [4096]u8 = undefined;
    var c = try Client.connect(io, path, rbuf, &wbuf);
    defer c.close();

    try c.send(if (monitor) "io.wifid.Monitor" else "io.wifid.GetState", .{}, monitor);
    var updates: usize = 0;
    while (true) {
        const raw = try c.receive();
        const reply = try std.json.parseFromSlice(Reply, gpa, raw, .{ .ignore_unknown_fields = true });
        defer reply.deinit();
        if (reply.value.@"error") |e| {
            std.debug.print("error: {s}\n", .{e});
            return error.Remote;
        }
        const params = reply.value.parameters orelse return error.BadReply;
        const state_json = params.object.get("state") orelse return error.BadReply;
        const state = try std.json.parseFromValue(State, gpa, state_json, .{ .ignore_unknown_fields = true });
        defer state.deinit();
        updates += 1;
        std.debug.print("update {d}: wifi {s}\n", .{ updates, if (state.value.wifiEnabled) "on" else "off" });
        for (state.value.devices) |d| {
            std.debug.print("  {s} {t}{s}{s}\n", .{ d.name, d.state, if (d.profile != null) " " else "", d.profile orelse "" });
        }
        for (state.value.networks) |n| {
            std.debug.print("  {s:<32} {d:>3}% {t}\n", .{ n.ssid, n.signal, n.security });
        }
        if (!reply.value.continues) break;
    }
}
