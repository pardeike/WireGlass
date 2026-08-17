import Foundation

public struct WireGuardTunnelStatus: Codable, Equatable, Sendable {
    public let running: Bool
    public let handshakeCompleted: Bool
    public let lastHandshakeUnix: Int64?
    public let receivedBytes: UInt64
    public let transmittedBytes: UInt64

    public init(
        running: Bool,
        handshakeCompleted: Bool,
        lastHandshakeUnix: Int64?,
        receivedBytes: UInt64,
        transmittedBytes: UInt64
    ) {
        self.running = running
        self.handshakeCompleted = handshakeCompleted
        self.lastHandshakeUnix = lastHandshakeUnix
        self.receivedBytes = receivedBytes
        self.transmittedBytes = transmittedBytes
    }
}

/// The native networking runtime used by an app-local WireGuard tunnel.
///
/// The runtime and the app protocol carried over the tunnel must share one
/// userspace network stack. WireGlass deliberately makes that dependency
/// explicit instead of changing the iOS system VPN configuration.
public protocol WireGuardTunnelRuntime: Sendable {
    func start(configuration: Data) async throws -> WireGuardTunnelStatus
    func status() async throws -> WireGuardTunnelStatus
    func stop() async throws
}

/// Serializes access to an app-local WireGuard runtime and only accepts
/// configurations that passed WireGlass validation.
public actor WireGuardTunnel {
    private let runtime: any WireGuardTunnelRuntime

    public init(runtime: any WireGuardTunnelRuntime) {
        self.runtime = runtime
    }

    @discardableResult
    public func start(configuration: WireGuardConfiguration) async throws -> WireGuardTunnelStatus {
        try await runtime.start(configuration: configuration.configurationDataForTunnel())
    }

    public func status() async throws -> WireGuardTunnelStatus {
        try await runtime.status()
    }

    public func stop() async throws {
        try await runtime.stop()
    }
}
