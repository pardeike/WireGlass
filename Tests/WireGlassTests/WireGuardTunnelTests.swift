import Foundation
@testable import WireGlass
import XCTest

final class WireGuardTunnelTests: XCTestCase {
    func testTunnelPassesValidatedConfigurationToRuntimeAndSerializesLifecycle() async throws {
        let runtime = RecordingRuntime()
        let tunnel = WireGuardTunnel(runtime: runtime)
        let configuration = try WireGuardConfiguration(qrPayload: makeConfiguration())

        let started = try await tunnel.start(configuration: configuration)
        let reported = try await tunnel.status()
        try await tunnel.stop()
        let startedConfiguration = await runtime.startedConfiguration()
        let wasStopped = await runtime.wasStopped()

        XCTAssertTrue(started.running)
        XCTAssertEqual(reported, started)
        XCTAssertEqual(
            startedConfiguration,
            configuration.configurationDataForTunnel()
        )
        XCTAssertTrue(wasStopped)
    }

    private func makeConfiguration() -> String {
        let privateKey = Data(repeating: 1, count: 32).base64EncodedString()
        let publicKey = Data(repeating: 2, count: 32).base64EncodedString()
        return """
            [Interface]
            PrivateKey = \(privateKey)
            Address = 10.8.0.2/32

            [Peer]
            PublicKey = \(publicKey)
            AllowedIPs = 192.168.1.0/24
            Endpoint = home.example.test:51820
            """
    }
}

private actor RecordingRuntime: WireGuardTunnelRuntime {
    private let runningStatus = WireGuardTunnelStatus(
        running: true,
        handshakeCompleted: false,
        lastHandshakeUnix: nil,
        receivedBytes: 0,
        transmittedBytes: 0
    )
    private var configuration: Data?
    private var stopped = false

    func start(configuration: Data) async throws -> WireGuardTunnelStatus {
        self.configuration = configuration
        return runningStatus
    }

    func status() async throws -> WireGuardTunnelStatus {
        runningStatus
    }

    func stop() async throws {
        stopped = true
    }

    func startedConfiguration() -> Data? {
        configuration
    }

    func wasStopped() -> Bool {
        stopped
    }
}
