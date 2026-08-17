import CryptoKit
import Foundation
import Security

struct WireGuardEnvelope: Codable, Equatable, Sendable {
    static let currentVersion = 1

    let version: Int
    let enclaveKeyRepresentation: Data
    let ephemeralPublicKey: Data
    let salt: Data
    let sealedConfiguration: Data
    let summary: WireGuardRedactedSummary

    static func seal(
        _ configuration: WireGuardConfiguration,
        for recipientPublicKey: P256.KeyAgreement.PublicKey,
        enclaveKeyRepresentation: Data
    ) throws -> WireGuardEnvelope {
        let ephemeralKey = P256.KeyAgreement.PrivateKey()
        let sharedSecret = try ephemeralKey.sharedSecretFromKeyAgreement(with: recipientPublicKey)
        let salt = try randomBytes(count: 32)
        let summary = configuration.redactedSummary
        let key = wrappingKey(sharedSecret: sharedSecret, salt: salt)
        let sealed = try AES.GCM.seal(
            configuration.configurationDataForTunnel(),
            using: key,
            authenticating: authenticatedMetadata(version: currentVersion, summary: summary)
        )
        guard let combined = sealed.combined else {
            throw WireGuardEnvelopeError.sealingFailed
        }

        return WireGuardEnvelope(
            version: currentVersion,
            enclaveKeyRepresentation: enclaveKeyRepresentation,
            ephemeralPublicKey: ephemeralKey.publicKey.x963Representation,
            salt: salt,
            sealedConfiguration: combined,
            summary: summary
        )
    }

    func ephemeralKey() throws -> P256.KeyAgreement.PublicKey {
        guard version == Self.currentVersion else {
            throw WireGuardEnvelopeError.unsupportedVersion
        }
        do {
            return try P256.KeyAgreement.PublicKey(x963Representation: ephemeralPublicKey)
        } catch {
            throw WireGuardEnvelopeError.invalidEnvelope
        }
    }

    func open(using sharedSecret: SharedSecret) throws -> WireGuardConfiguration {
        guard version == Self.currentVersion else {
            throw WireGuardEnvelopeError.unsupportedVersion
        }
        do {
            let sealedBox = try AES.GCM.SealedBox(combined: sealedConfiguration)
            let plaintext = try AES.GCM.open(
                sealedBox,
                using: Self.wrappingKey(sharedSecret: sharedSecret, salt: salt),
                authenticating: Self.authenticatedMetadata(version: version, summary: summary)
            )
            let configuration = try WireGuardConfiguration(payload: plaintext)
            guard configuration.redactedSummary == summary else {
                throw WireGuardEnvelopeError.invalidEnvelope
            }
            return configuration
        } catch let error as WireGuardEnvelopeError {
            throw error
        } catch {
            throw WireGuardEnvelopeError.openingFailed
        }
    }
}

enum WireGuardEnvelopeError: Error, Equatable, LocalizedError, Sendable {
    case sealingFailed
    case unsupportedVersion
    case invalidEnvelope
    case openingFailed
    case randomGenerationFailed

    var errorDescription: String? {
        switch self {
        case .sealingFailed:
            "WireGlass could not protect the configuration."
        case .unsupportedVersion:
            "This protected configuration is not supported. Configure access again."
        case .invalidEnvelope:
            "The protected configuration is invalid. Configure access again."
        case .openingFailed:
            "WireGlass could not unlock the protected configuration."
        case .randomGenerationFailed:
            "WireGlass could not obtain secure random data."
        }
    }
}

extension WireGuardEnvelope {
    fileprivate static func randomBytes(count: Int) throws -> Data {
        var data = Data(count: count)
        let status = data.withUnsafeMutableBytes { bytes in
            SecRandomCopyBytes(kSecRandomDefault, count, bytes.baseAddress!)
        }
        guard status == errSecSuccess else {
            throw WireGuardEnvelopeError.randomGenerationFailed
        }
        return data
    }

    fileprivate static func wrappingKey(sharedSecret: SharedSecret, salt: Data) -> SymmetricKey {
        sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: salt,
            sharedInfo: Data("Glasswing WireGuard envelope v1".utf8),
            outputByteCount: 32
        )
    }

    fileprivate static func authenticatedMetadata(version: Int, summary: WireGuardRedactedSummary) -> Data {
        Data(
            "\(version)\u{0}\(summary.peerFingerprint)\u{0}\(summary.endpointKind)\u{0}"
                .appending("\(summary.endpointPort)\u{0}\(summary.tunnelAddressCount)\u{0}")
                .appending("\(summary.allowedRouteCount)\u{0}\(summary.usesPresharedKey)")
                .utf8
        )
    }
}
