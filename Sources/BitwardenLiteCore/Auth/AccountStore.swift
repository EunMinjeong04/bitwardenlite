import Foundation

/// Persisted metadata for a logged-in Bitwarden account (no master password or plaintext key stored here).
public struct StoredAccount: Codable, Equatable, Identifiable, Sendable {
    public var id: String { userId }
    public let userId: String
    public let email: String
    public let server: ServerConfig
    public var biometricEnabled: Bool
    public let addedAt: Date

    public init(
        userId: String,
        email: String,
        server: ServerConfig,
        biometricEnabled: Bool = true,
        addedAt: Date = Date()
    ) {
        self.userId = userId.lowercased()
        self.email = email
        self.server = server
        self.biometricEnabled = biometricEnabled
        self.addedAt = addedAt
    }
}

/// Persistent app configuration shared between `BitwardenLite` UI and `bitwarden-lite-host`.
public struct AppConfiguration: Codable, Equatable, Sendable {
    public var deviceIdentifier: String
    public var allowPasswordFallback: Bool
    public var customExtensionOrigins: [String]
    public var customBrowserPaths: [String]

    public init(
        deviceIdentifier: String = UUID().uuidString.lowercased(),
        allowPasswordFallback: Bool = false,
        customExtensionOrigins: [String] = [],
        customBrowserPaths: [String] = []
    ) {
        self.deviceIdentifier = deviceIdentifier
        self.allowPasswordFallback = allowPasswordFallback
        self.customExtensionOrigins = customExtensionOrigins
        self.customBrowserPaths = customBrowserPaths
    }
}

/// File-backed store in `~/Library/Application Support/BitwardenLite/` for accounts and app config.
public final class AccountStore {
    public let directoryURL: URL
    private let accountsURL: URL
    private let configURL: URL
    private let fileManager = FileManager.default
    private let encoder: JSONEncoder
    private let decoder: JSONDecoder

    public static var defaultDirectoryURL: URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support")
        return appSupport.appendingPathComponent("BitwardenLite", isDirectory: true)
    }

    public init(directoryURL: URL = AccountStore.defaultDirectoryURL) {
        self.directoryURL = directoryURL
        self.accountsURL = directoryURL.appendingPathComponent("accounts.json")
        self.configURL = directoryURL.appendingPathComponent("config.json")

        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        enc.dateEncodingStrategy = .iso8601
        self.encoder = enc

        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        self.decoder = dec
    }

    private func ensureDirectory() throws {
        if !fileManager.fileExists(atPath: directoryURL.path) {
            try fileManager.createDirectory(
                at: directoryURL,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        }
    }

    private func writeSecure(_ data: Data, to url: URL) throws {
        try ensureDirectory()
        try data.write(to: url, options: [.atomic])
        try? fileManager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }

    // MARK: - Accounts

    public func loadAccounts() -> [StoredAccount] {
        guard let data = try? Data(contentsOf: accountsURL) else {
            return []
        }
        return (try? decoder.decode([StoredAccount].self, from: data)) ?? []
    }

    public func saveAccounts(_ accounts: [StoredAccount]) throws {
        let data = try encoder.encode(accounts)
        try writeSecure(data, to: accountsURL)
    }

    public func upsertAccount(_ account: StoredAccount) throws {
        var accounts = loadAccounts()
        let normalizedId = account.userId.lowercased()
        if let idx = accounts.firstIndex(where: { $0.userId.lowercased() == normalizedId }) {
            accounts[idx] = account
        } else {
            accounts.append(account)
        }
        try saveAccounts(accounts)
    }

    public func removeAccount(userId: String) throws {
        let normalizedId = userId.lowercased()
        let accounts = loadAccounts().filter { $0.userId.lowercased() != normalizedId }
        try saveAccounts(accounts)
    }

    public func account(forUserId userId: String) -> StoredAccount? {
        let normalizedId = userId.lowercased()
        return loadAccounts().first { $0.userId.lowercased() == normalizedId }
    }

    // MARK: - App Configuration

    public func loadConfig() -> AppConfiguration {
        if let data = try? Data(contentsOf: configURL),
           let cfg = try? decoder.decode(AppConfiguration.self, from: data) {
            return cfg
        }
        let fresh = AppConfiguration()
        try? saveConfig(fresh)
        return fresh
    }

    public func saveConfig(_ config: AppConfiguration) throws {
        let data = try encoder.encode(config)
        try writeSecure(data, to: configURL)
    }
}
