import CryptoKit
import Foundation
import Network

public struct WireGuardRedactedSummary: Codable, Equatable, Sendable {
    public let peerFingerprint: String
    public let endpointKind: String
    public let endpointPort: UInt16
    public let tunnelAddressCount: Int
    public let allowedRouteCount: Int
    public let usesPresharedKey: Bool

    public init(
        peerFingerprint: String,
        endpointKind: String,
        endpointPort: UInt16,
        tunnelAddressCount: Int,
        allowedRouteCount: Int,
        usesPresharedKey: Bool
    ) {
        self.peerFingerprint = peerFingerprint
        self.endpointKind = endpointKind
        self.endpointPort = endpointPort
        self.tunnelAddressCount = tunnelAddressCount
        self.allowedRouteCount = allowedRouteCount
        self.usesPresharedKey = usesPresharedKey
    }
}

public struct WireGuardConfiguration: Equatable, Sendable, CustomDebugStringConvertible {
    public static let maximumPayloadSize = 32 * 1_024

    public let addresses: [String]
    public let nameServers: [String]
    public let allowedRoutes: [String]
    public let endpointPort: UInt16
    public let redactedSummary: WireGuardRedactedSummary

    private let canonicalPayload: Data

    public init(payload: Data) throws {
        guard payload.count <= Self.maximumPayloadSize else {
            throw WireGuardConfigurationError.payloadTooLarge
        }
        guard !payload.contains(0), var text = String(data: payload, encoding: .utf8) else {
            throw WireGuardConfigurationError.invalidText
        }

        text = text.replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")

        let parsed = try Self.parse(text)
        addresses = parsed.addresses
        nameServers = parsed.nameServers
        allowedRoutes = parsed.allowedRoutes
        endpointPort = parsed.endpoint.port
        redactedSummary = WireGuardRedactedSummary(
            peerFingerprint: Self.fingerprint(parsed.peerPublicKey),
            endpointKind: parsed.endpoint.kind,
            endpointPort: parsed.endpoint.port,
            tunnelAddressCount: parsed.addresses.count,
            allowedRouteCount: parsed.allowedRoutes.count,
            usesPresharedKey: parsed.hasPresharedKey
        )
        canonicalPayload = Data(text.utf8)
    }

    public init(qrPayload: String) throws {
        try self.init(payload: Data(qrPayload.utf8))
    }

    public var debugDescription: String {
        "WireGuardConfiguration(peer: \(redactedSummary.peerFingerprint), "
            + "endpoint: \(redactedSummary.endpointKind):\(redactedSummary.endpointPort), "
            + "addresses: \(addresses.count), routes: \(allowedRoutes.count))"
    }

    /// Secret-bearing wg-quick data for the in-process tunnel only. Never log or persist it unsealed.
    public func configurationDataForTunnel() -> Data {
        canonicalPayload
    }
}

public enum WireGuardConfigurationError: Error, Equatable, LocalizedError, Sendable {
    case payloadTooLarge
    case invalidText
    case invalidSyntax(line: Int)
    case unsupportedSection(line: Int)
    case duplicateSection(line: Int)
    case fieldOutsideSection(line: Int)
    case unsupportedField(String, line: Int)
    case duplicateField(String, line: Int)
    case missingField(String)
    case invalidKey(String, line: Int?)
    case invalidAddress(String, line: Int)
    case invalidEndpoint(line: Int)
    case invalidNumber(String, line: Int)

    public var errorDescription: String? {
        switch self {
        case .payloadTooLarge:
            "The configuration is larger than WireGlass accepts."
        case .invalidText:
            "The configuration is not valid UTF-8 text."
        case .invalidSyntax(let line):
            "The configuration has invalid syntax on line \(line)."
        case .unsupportedSection(let line):
            "The configuration has an unsupported section on line \(line)."
        case .duplicateSection(let line):
            "The configuration repeats a section on line \(line)."
        case .fieldOutsideSection(let line):
            "The configuration has a field outside a section on line \(line)."
        case .unsupportedField(let field, let line):
            "The configuration uses unsupported field \(field) on line \(line)."
        case .duplicateField(let field, let line):
            "The configuration repeats field \(field) on line \(line)."
        case .missingField(let field):
            "The configuration is missing required field \(field)."
        case .invalidKey(let field, let line):
            if let line {
                "The configuration has an invalid \(field) on line \(line)."
            } else {
                "The configuration has an invalid \(field)."
            }
        case .invalidAddress(let field, let line):
            "The configuration has an invalid \(field) on line \(line)."
        case .invalidEndpoint(let line):
            "The configuration has an invalid Endpoint on line \(line)."
        case .invalidNumber(let field, let line):
            "The configuration has an invalid \(field) on line \(line)."
        }
    }
}

extension WireGuardConfiguration {
    fileprivate enum Section: String {
        case interface = "interface"
        case peer = "peer"
    }

    fileprivate struct ParsedConfiguration {
        var addresses: [String]
        var nameServers: [String]
        var allowedRoutes: [String]
        var endpoint: ParsedEndpoint
        var peerPublicKey: Data
        var hasPresharedKey: Bool
    }

    fileprivate struct ParsedEndpoint {
        var kind: String
        var port: UInt16
    }

    fileprivate struct Field {
        var value: String
        var line: Int
    }

    fileprivate static func parse(_ text: String) throws -> ParsedConfiguration {
        var currentSection: Section?
        var seenSections = Set<Section>()
        var fields: [Section: [String: Field]] = [:]

        for (offset, rawLine) in text.split(separator: "\n", omittingEmptySubsequences: false).enumerated() {
            let lineNumber = offset + 1
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty, !line.hasPrefix("#"), !line.hasPrefix(";") else {
                continue
            }

            if line.hasPrefix("[") || line.hasSuffix("]") {
                guard line.hasPrefix("["), line.hasSuffix("]"), line.count > 2 else {
                    throw WireGuardConfigurationError.invalidSyntax(line: lineNumber)
                }
                let name = line.dropFirst().dropLast().trimmingCharacters(in: .whitespaces).lowercased()
                guard let section = Section(rawValue: name) else {
                    throw WireGuardConfigurationError.unsupportedSection(line: lineNumber)
                }
                guard seenSections.insert(section).inserted else {
                    throw WireGuardConfigurationError.duplicateSection(line: lineNumber)
                }
                currentSection = section
                continue
            }

            guard let currentSection else {
                throw WireGuardConfigurationError.fieldOutsideSection(line: lineNumber)
            }
            guard let equals = line.firstIndex(of: "=") else {
                throw WireGuardConfigurationError.invalidSyntax(line: lineNumber)
            }

            let rawKey = line[..<equals].trimmingCharacters(in: .whitespaces)
            let value = line[line.index(after: equals)...].trimmingCharacters(in: .whitespaces)
            guard !rawKey.isEmpty, !value.isEmpty else {
                throw WireGuardConfigurationError.invalidSyntax(line: lineNumber)
            }

            let key = rawKey.lowercased()
            guard allowedFields[currentSection, default: []].contains(key) else {
                throw WireGuardConfigurationError.unsupportedField(String(rawKey), line: lineNumber)
            }
            guard fields[currentSection]?[key] == nil else {
                throw WireGuardConfigurationError.duplicateField(String(rawKey), line: lineNumber)
            }
            fields[currentSection, default: [:]][key] = Field(value: String(value), line: lineNumber)
        }

        guard seenSections.contains(.interface) else {
            throw WireGuardConfigurationError.missingField("[Interface]")
        }
        guard seenSections.contains(.peer) else {
            throw WireGuardConfigurationError.missingField("[Peer]")
        }

        let privateKey = try requiredField(
            "privatekey", displayName: "PrivateKey", in: .interface, fields: fields)
        _ = try parseKey(privateKey, displayName: "PrivateKey")

        let addressField = try requiredField(
            "address", displayName: "Address", in: .interface, fields: fields)
        let addresses = try parseCIDRs(addressField, displayName: "Address")

        let publicKey = try requiredField("publickey", displayName: "PublicKey", in: .peer, fields: fields)
        let peerPublicKey = try parseKey(publicKey, displayName: "PublicKey")

        let routeField = try requiredField("allowedips", displayName: "AllowedIPs", in: .peer, fields: fields)
        let allowedRoutes = try parseCIDRs(routeField, displayName: "AllowedIPs")

        let endpointField = try requiredField("endpoint", displayName: "Endpoint", in: .peer, fields: fields)
        let endpoint = try parseEndpoint(endpointField)

        if let mtu = fields[.interface]?["mtu"] {
            guard let value = UInt16(mtu.value), value >= 576 else {
                throw WireGuardConfigurationError.invalidNumber("MTU", line: mtu.line)
            }
        }
        if let keepalive = fields[.peer]?["persistentkeepalive"] {
            guard UInt16(keepalive.value) != nil else {
                throw WireGuardConfigurationError.invalidNumber("PersistentKeepalive", line: keepalive.line)
            }
        }

        var hasPresharedKey = false
        if let presharedKey = fields[.peer]?["presharedkey"] {
            _ = try parseKey(presharedKey, displayName: "PresharedKey")
            hasPresharedKey = true
        }

        let nameServers = fields[.interface]?["dns"].map(splitCommaSeparated) ?? []
        return ParsedConfiguration(
            addresses: addresses,
            nameServers: nameServers,
            allowedRoutes: allowedRoutes,
            endpoint: endpoint,
            peerPublicKey: peerPublicKey,
            hasPresharedKey: hasPresharedKey
        )
    }

    fileprivate static let allowedFields: [Section: Set<String>] = [
        .interface: ["privatekey", "address", "dns", "mtu"],
        .peer: ["publickey", "presharedkey", "allowedips", "endpoint", "persistentkeepalive"],
    ]

    fileprivate static func requiredField(
        _ key: String,
        displayName: String,
        in section: Section,
        fields: [Section: [String: Field]]
    ) throws -> Field {
        guard let field = fields[section]?[key] else {
            throw WireGuardConfigurationError.missingField(displayName)
        }
        return field
    }

    fileprivate static func parseKey(_ field: Field, displayName: String) throws -> Data {
        guard let decoded = Data(base64Encoded: field.value), decoded.count == 32 else {
            throw WireGuardConfigurationError.invalidKey(displayName, line: field.line)
        }
        return decoded
    }

    fileprivate static func parseCIDRs(_ field: Field, displayName: String) throws -> [String] {
        let values = splitCommaSeparated(field)
        guard !values.isEmpty else {
            throw WireGuardConfigurationError.invalidAddress(displayName, line: field.line)
        }
        for value in values {
            let components = value.split(separator: "/", omittingEmptySubsequences: false)
            guard components.count == 2, let prefix = Int(components[1]) else {
                throw WireGuardConfigurationError.invalidAddress(displayName, line: field.line)
            }
            let address = String(components[0])
            let valid =
                (IPv4Address(address) != nil && (0...32).contains(prefix))
                || (IPv6Address(address) != nil && (0...128).contains(prefix))
            guard valid else {
                throw WireGuardConfigurationError.invalidAddress(displayName, line: field.line)
            }
        }
        return values
    }

    fileprivate static func splitCommaSeparated(_ field: Field) -> [String] {
        field.value.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter {
            !$0.isEmpty
        }
    }

    fileprivate static func parseEndpoint(_ field: Field) throws -> ParsedEndpoint {
        let host: String
        let portText: String
        if field.value.hasPrefix("[") {
            guard let closingBracket = field.value.firstIndex(of: "]") else {
                throw WireGuardConfigurationError.invalidEndpoint(line: field.line)
            }
            host = String(field.value[field.value.index(after: field.value.startIndex)..<closingBracket])
            let remainder = field.value[field.value.index(after: closingBracket)...]
            guard remainder.hasPrefix(":"), remainder.count > 1 else {
                throw WireGuardConfigurationError.invalidEndpoint(line: field.line)
            }
            portText = String(remainder.dropFirst())
        } else {
            guard let colon = field.value.lastIndex(of: ":") else {
                throw WireGuardConfigurationError.invalidEndpoint(line: field.line)
            }
            host = String(field.value[..<colon])
            portText = String(field.value[field.value.index(after: colon)...])
        }

        guard !host.isEmpty, let port = UInt16(portText), port > 0 else {
            throw WireGuardConfigurationError.invalidEndpoint(line: field.line)
        }
        let kind: String
        if IPv4Address(host) != nil {
            kind = "IPv4"
        } else if IPv6Address(host) != nil {
            kind = "IPv6"
        } else if validHostname(host) {
            kind = "hostname"
        } else {
            throw WireGuardConfigurationError.invalidEndpoint(line: field.line)
        }
        return ParsedEndpoint(kind: kind, port: port)
    }

    fileprivate static func validHostname(_ value: String) -> Bool {
        guard value.count <= 253, !value.hasPrefix("."), !value.hasSuffix(".") else {
            return false
        }
        return value.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { label in
            guard !label.isEmpty, label.count <= 63, label.first != "-", label.last != "-" else {
                return false
            }
            return label.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" }
        }
    }

    fileprivate static func fingerprint(_ key: Data) -> String {
        SHA256.hash(data: key).prefix(6).map { String(format: "%02X", $0) }.joined(separator: ":")
    }
}
