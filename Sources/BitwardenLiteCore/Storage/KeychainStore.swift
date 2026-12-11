import Foundation
import Security

/// Abstraction over user key persistence so IPC/biometric logic can be unit tested without Keychain prompts.
public protocol UserKeyStore: Sendable {
    func saveUserKey(_ userKey: Data, forUserId userId: String) throws
    func loadUserKey(forUserId userId: String) throws -> Data?
    func hasUserKey(forUserId userId: String) -> Bool
    func deleteUserKey(forUserId userId: String) throws
}

/// macOS login Keychain store for Bitwarden User Keys.
///
/// When running from inside `BitwardenLite.app`, creates a `SecAccess` descriptor trusting both
/// `BitwardenLite` and `bitwarden-lite-host` so the browser-spawned Native Messaging Host can read
/// keys stored by the Menu Bar app without unexpected Keychain ACL dialogs even on ad-hoc builds.
public final class MacKeychainStore: UserKeyStore, @unchecked Sendable {
    public enum KeychainError: Error, LocalizedError {
        case unhandledStatus(OSStatus)
        case invalidStoredData

        public var errorDescription: String? {
            switch self {
            case .unhandledStatus(let status):
                let message = SecCopyErrorMessageString(status, nil) as String? ?? "OSStatus \(status)"
                return "Keychain error: \(message)"
            case .invalidStoredData:
                return "Stored Keychain item is not valid User Key data"
            }
        }
    }

    public static let defaultService = "com.bitwardenlite.userkeys"
    public let service: String
    private let trustedBinaryPaths: [String]

    public init(
        service: String = MacKeychainStore.defaultService,
        trustedBinaryPaths: [String] = MacKeychainStore.discoverAppBinaryPaths()
    ) {
        self.service = service
        self.trustedBinaryPaths = trustedBinaryPaths
    }

    /// Discovers sibling `BitwardenLite` and `bitwarden-lite-host` binaries inside the `.app` bundle.
    public static func discoverAppBinaryPaths() -> [String] {
        guard let execURL = Bundle.main.executableURL?.resolvingSymlinksInPath() else {
            return []
        }
        let macOSDir = execURL.deletingLastPathComponent()
        let candidates = [
            macOSDir.appendingPathComponent("BitwardenLite").path,
            macOSDir.appendingPathComponent("bitwarden-lite-host").path,
        ]
        let fm = FileManager.default
        let existing = candidates.filter { fm.fileExists(atPath: $0) }
        return existing.isEmpty ? [execURL.path] : existing
    }

    public func saveUserKey(_ userKey: Data, forUserId userId: String) throws {
        let account = userId.lowercased()
        let base64Data = Data(userKey.base64EncodedString().utf8)

        // Delete any existing item first so SecAccess ACL is cleanly applied on add.
        try? deleteUserKey(forUserId: account)

        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrLabel as String: "BitwardenLite User Key (\(account))",
            kSecValueData as String: base64Data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]

        if let access = makeSharedSecAccess(label: "BitwardenLite User Key (\(account))") {
            query[kSecAttrAccess as String] = access
        }

        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw KeychainError.unhandledStatus(status)
        }
    }

    public func loadUserKey(forUserId userId: String) throws -> Data? {
        let account = userId.lowercased()
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]

        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw KeychainError.unhandledStatus(status)
        }
        guard let rawData = result as? Data,
              let b64String = String(data: rawData, encoding: .utf8),
              let decoded = Data(base64Encoded: b64String) else {
            throw KeychainError.invalidStoredData
        }
        return decoded
    }

    public func hasUserKey(forUserId userId: String) -> Bool {
        let account = userId.lowercased()
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        let status = SecItemCopyMatching(query as CFDictionary, nil)
        return status == errSecSuccess
    }

    public func deleteUserKey(forUserId userId: String) throws {
        let account = userId.lowercased()
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError.unhandledStatus(status)
        }
    }

    private func makeSharedSecAccess(label: String) -> SecAccess? {
        guard !trustedBinaryPaths.isEmpty else { return nil }
        var trustedApps: [SecTrustedApplication] = []
        for path in trustedBinaryPaths {
            var appRef: SecTrustedApplication?
            let status = SecTrustedApplicationCreateFromPath(path, &appRef)
            if status == errSecSuccess, let appRef {
                trustedApps.append(appRef)
            }
        }
        guard !trustedApps.isEmpty else { return nil }

        var accessRef: SecAccess?
        let status = SecAccessCreate(label as CFString, trustedApps as CFArray, &accessRef)
        guard status == errSecSuccess else {
            return nil
        }
        return accessRef
    }
}
