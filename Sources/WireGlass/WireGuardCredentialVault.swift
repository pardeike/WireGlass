import CryptoKit
import Foundation
import LocalAuthentication
import Security

@MainActor
public final class WireGuardCredentialVault {
    public enum StoredState: Equatable {
        case notConfigured
        case configured(WireGuardRedactedSummary)
    }

    private let service: String
    private let account: String

    public init(service: String, account: String = "primary") {
        self.service = service
        self.account = account
    }

    public func state() throws -> StoredState {
        do {
            return .configured(try loadEnvelope().summary)
        } catch WireGuardCredentialVaultError.notConfigured {
            return .notConfigured
        }
    }

    public func store(_ configuration: WireGuardConfiguration) throws {
        guard SecureEnclave.isAvailable else {
            throw WireGuardCredentialVaultError.secureEnclaveUnavailable
        }

        var accessControlError: Unmanaged<CFError>?
        guard
            let accessControl = SecAccessControlCreateWithFlags(
                nil,
                kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
                [.privateKeyUsage, .userPresence],
                &accessControlError
            )
        else {
            if let accessControlError {
                throw accessControlError.takeRetainedValue()
            }
            throw WireGuardCredentialVaultError.accessControlFailed
        }

        let enclaveKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: accessControl)
        let envelope = try WireGuardEnvelope.seal(
            configuration,
            for: enclaveKey.publicKey,
            enclaveKeyRepresentation: enclaveKey.dataRepresentation
        )
        let encoded = try JSONEncoder().encode(envelope)
        try saveAtomically(encoded)
    }

    public func unlock(
        reason: String,
        context suppliedContext: LAContext? = nil
    ) throws -> WireGuardConfiguration {
        guard SecureEnclave.isAvailable else {
            throw WireGuardCredentialVaultError.secureEnclaveUnavailable
        }

        let envelope = try loadEnvelope()
        let context = suppliedContext ?? LAContext()
        context.localizedReason = reason
        context.localizedCancelTitle = "Keep Locked"

        let enclaveKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: envelope.enclaveKeyRepresentation,
            authenticationContext: context
        )
        let sharedSecret = try enclaveKey.sharedSecretFromKeyAgreement(with: envelope.ephemeralKey())
        return try envelope.open(using: sharedSecret)
    }

    public func remove() throws {
        let status = SecItemDelete(baseQuery as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw WireGuardCredentialVaultError.keychain(status)
        }
    }
}

public enum WireGuardCredentialVaultError: Error, Equatable, LocalizedError {
    case notConfigured
    case secureEnclaveUnavailable
    case accessControlFailed
    case invalidStoredEnvelope
    case keychain(OSStatus)

    public var errorDescription: String? {
        switch self {
        case .notConfigured:
            "No protected WireGuard configuration is stored."
        case .secureEnclaveUnavailable:
            "The Secure Enclave is unavailable on this device."
        case .accessControlFailed:
            "WireGlass could not create device-passcode protection."
        case .invalidStoredEnvelope:
            "The protected configuration is damaged. Configure access again."
        case .keychain(let status):
            "The Keychain operation failed (\(status))."
        }
    }
}

extension WireGuardCredentialVault {
    fileprivate var baseQuery: [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
        ]
    }

    fileprivate func loadEnvelope() throws -> WireGuardEnvelope {
        var query = baseQuery
        query[kSecReturnData as String] = kCFBooleanTrue
        query[kSecMatchLimit as String] = kSecMatchLimitOne

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            throw WireGuardCredentialVaultError.notConfigured
        }
        guard status == errSecSuccess else {
            throw WireGuardCredentialVaultError.keychain(status)
        }
        guard let data = result as? Data else {
            throw WireGuardCredentialVaultError.invalidStoredEnvelope
        }
        do {
            return try JSONDecoder().decode(WireGuardEnvelope.self, from: data)
        } catch {
            throw WireGuardCredentialVaultError.invalidStoredEnvelope
        }
    }

    fileprivate func saveAtomically(_ data: Data) throws {
        let update: [String: Any] = [kSecValueData as String: data]
        let updateStatus = SecItemUpdate(baseQuery as CFDictionary, update as CFDictionary)
        if updateStatus == errSecSuccess {
            return
        }
        guard updateStatus == errSecItemNotFound else {
            throw WireGuardCredentialVaultError.keychain(updateStatus)
        }

        var addition = baseQuery
        addition[kSecValueData as String] = data
        addition[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        let addStatus = SecItemAdd(addition as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw WireGuardCredentialVaultError.keychain(addStatus)
        }
    }
}
