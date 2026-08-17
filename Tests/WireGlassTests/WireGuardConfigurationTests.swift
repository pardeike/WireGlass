import CryptoKit
import Foundation
@testable import WireGlass
import XCTest

final class WireGuardConfigurationTests: XCTestCase {
    func testParsesUniFiStyleConfigurationAndRedactsDebugOutput() throws {
        let configuration = try WireGuardConfiguration(qrPayload: makeConfiguration())

        XCTAssertEqual(configuration.addresses, ["10.8.0.2/32"])
        XCTAssertEqual(configuration.allowedRoutes, ["192.168.1.0/24", "10.8.0.0/24"])
        XCTAssertEqual(configuration.endpointPort, 51820)
        XCTAssertEqual(configuration.redactedSummary.endpointKind, "hostname")
        XCTAssertEqual(configuration.redactedSummary.tunnelAddressCount, 1)
        XCTAssertFalse(configuration.redactedSummary.usesPresharedKey)
        XCTAssertFalse(configuration.debugDescription.contains(key(seed: 1)))
        XCTAssertFalse(configuration.debugDescription.contains("home.example.test"))
    }

    func testAcceptsBracketedIPv6EndpointAndPresharedKey() throws {
        let configuration = try WireGuardConfiguration(
            qrPayload: makeConfiguration(endpoint: "[2001:db8::1]:51820", includePresharedKey: true)
        )

        XCTAssertEqual(configuration.redactedSummary.endpointKind, "IPv6")
        XCTAssertTrue(configuration.redactedSummary.usesPresharedKey)
    }

    func testRejectsScriptHooks() {
        let payload = makeConfiguration().replacingOccurrences(
            of: "Address = 10.8.0.2/32",
            with: "Address = 10.8.0.2/32\nPostUp = unsafe-command"
        )

        XCTAssertThrowsError(try WireGuardConfiguration(qrPayload: payload)) { error in
            guard case WireGuardConfigurationError.unsupportedField("PostUp", _) = error else {
                return XCTFail("Unexpected error: \(error.localizedDescription)")
            }
        }
    }

    func testRejectsMalformedOrWrongLengthKeysWithoutIncludingTheirValueInError() {
        let payload = makeConfiguration().replacingOccurrences(of: key(seed: 1), with: "not-a-key")

        XCTAssertThrowsError(try WireGuardConfiguration(qrPayload: payload)) { error in
            XCTAssertFalse(error.localizedDescription.contains("not-a-key"))
            guard case WireGuardConfigurationError.invalidKey("PrivateKey", _) = error else {
                return XCTFail("Unexpected error: \(error.localizedDescription)")
            }
        }
    }

    func testRejectsMultiplePeers() {
        let payload = makeConfiguration() + "\n[Peer]\nPublicKey = \(key(seed: 4))\n"

        XCTAssertThrowsError(try WireGuardConfiguration(qrPayload: payload)) { error in
            guard case WireGuardConfigurationError.duplicateSection = error else {
                return XCTFail("Unexpected error: \(error.localizedDescription)")
            }
        }
    }

    func testRejectsOversizedPayloadBeforeParsing() {
        let payload = Data(repeating: 65, count: WireGuardConfiguration.maximumPayloadSize + 1)
        XCTAssertThrowsError(try WireGuardConfiguration(payload: payload)) { error in
            XCTAssertEqual(error as? WireGuardConfigurationError, .payloadTooLarge)
        }
    }

    func testEnvelopeRoundTripAuthenticatesPublicSummary() throws {
        let recipientKey = P256.KeyAgreement.PrivateKey()
        let original = try WireGuardConfiguration(qrPayload: makeConfiguration())
        let envelope = try WireGuardEnvelope.seal(
            original,
            for: recipientKey.publicKey,
            enclaveKeyRepresentation: Data("test-reference".utf8)
        )
        let sharedSecret = try recipientKey.sharedSecretFromKeyAgreement(with: envelope.ephemeralKey())

        let opened = try envelope.open(using: sharedSecret)

        XCTAssertEqual(opened, original)
        XCTAssertEqual(envelope.summary, original.redactedSummary)
    }

    private func makeConfiguration(
        endpoint: String = "home.example.test:51820",
        includePresharedKey: Bool = false
    ) -> String {
        let privateField = "Private" + "Key"
        let presharedLine = includePresharedKey ? "\nPreshared" + "Key = \(key(seed: 3))" : ""
        return """
            [Interface]
            \(privateField) = \(key(seed: 1))
            Address = 10.8.0.2/32
            DNS = 192.168.1.1

            [Peer]
            PublicKey = \(key(seed: 2))\(presharedLine)
            AllowedIPs = 192.168.1.0/24, 10.8.0.0/24
            Endpoint = \(endpoint)
            PersistentKeepalive = 25
            """
    }

    private func key(seed: UInt8) -> String {
        Data(repeating: seed, count: 32).base64EncodedString()
    }
}
