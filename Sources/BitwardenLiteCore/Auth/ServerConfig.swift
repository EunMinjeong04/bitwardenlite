import Foundation

/// Bitwarden server endpoint configuration supporting Official US, Official EU,
/// Self-Hosted (single base URL), and Custom (explicit Identity & API URLs).
public struct ServerConfig: Codable, Equatable, Hashable, Sendable {
    public enum Kind: String, Codable, CaseIterable, Identifiable, Sendable {
        case us
        case eu
        case selfHosted
        case custom

        public var id: String { rawValue }

        public var displayName: String {
            switch self {
            case .us: return "Bitwarden US (bitwarden.com)"
            case .eu: return "Bitwarden EU (bitwarden.eu)"
            case .selfHosted: return "Self-Hosted (Vaultwarden / Bitwarden)"
            case .custom: return "Custom Endpoints"
            }
        }
    }

    public enum ConfigError: Error, LocalizedError, Equatable {
        case invalidURL(String)

        public var errorDescription: String? {
            switch self {
            case .invalidURL(let raw):
                return "Invalid server URL: '\(raw)'. Expected http:// or https:// URL."
            }
        }
    }

    public let kind: Kind
    public let baseURL: String?
    public let identityURL: String
    public let apiURL: String

    public static let us = ServerConfig(
        kind: .us,
        baseURL: "https://vault.bitwarden.com",
        identityURL: "https://identity.bitwarden.com",
        apiURL: "https://api.bitwarden.com"
    )

    public static let eu = ServerConfig(
        kind: .eu,
        baseURL: "https://vault.bitwarden.eu",
        identityURL: "https://identity.bitwarden.eu",
        apiURL: "https://api.bitwarden.eu"
    )

    public init(kind: Kind, baseURL: String?, identityURL: String, apiURL: String) {
        self.kind = kind
        self.baseURL = baseURL
        self.identityURL = identityURL
        self.apiURL = apiURL
    }

    public static func selfHosted(baseURL: String) throws -> ServerConfig {
        let normalized = try normalizeURL(baseURL)
        return ServerConfig(
            kind: .selfHosted,
            baseURL: normalized,
            identityURL: "\(normalized)/identity",
            apiURL: "\(normalized)/api"
        )
    }

    public static func custom(identityURL: String, apiURL: String, baseURL: String? = nil) throws -> ServerConfig {
        let normIdentity = try normalizeURL(identityURL)
        let normApi = try normalizeURL(apiURL)
        let normBase = try baseURL.flatMap { trimmed -> String? in
            let s = trimmed.trimmingCharacters(in: .whitespacesAndNewlines)
            return s.isEmpty ? nil : s
        }.map { try normalizeURL($0) }
        return ServerConfig(
            kind: .custom,
            baseURL: normBase,
            identityURL: normIdentity,
            apiURL: normApi
        )
    }

    public var displayLabel: String {
        switch kind {
        case .us:
            return "bitwarden.com"
        case .eu:
            return "bitwarden.eu"
        case .selfHosted:
            return baseURL ?? identityURL
        case .custom:
            return URL(string: identityURL)?.host ?? identityURL
        }
    }

    public static func normalizeURL(_ raw: String) throws -> String {
        var trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw ConfigError.invalidURL(raw)
        }
        if !trimmed.contains("://") {
            trimmed = "https://\(trimmed)"
        }
        while trimmed.hasSuffix("/") {
            trimmed.removeLast()
        }
        guard let components = URLComponents(string: trimmed),
              let scheme = components.scheme?.lowercased(),
              scheme == "https" || scheme == "http",
              let host = components.host,
              !host.isEmpty else {
            throw ConfigError.invalidURL(raw)
        }
        return trimmed
    }
}
