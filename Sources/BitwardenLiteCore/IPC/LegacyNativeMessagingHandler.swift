import Foundation

/// Implements the legacy Bitwarden Native Messaging protocol (RSA-OAEP-SHA1 `setupEncryption`
/// + AES-256-CBC-HMAC `EncString` commands) for compatibility with older Bitwarden extensions.
public final class LegacyNativeMessagingHandler {
    private let accountProvider: () -> [StoredAccount]
    private let keyStore: UserKeyStore
    private let biometrics: BiometricAuthenticating
    private let allowPasswordFallbackProvider: () -> Bool
    private let log: (String) -> Void

    private var sharedSecretsByAppId: [String: Data] = [:]

    public init(
        accountProvider: @escaping () -> [StoredAccount],
        keyStore: UserKeyStore,
        biometrics: BiometricAuthenticating,
        allowPasswordFallbackProvider: @escaping () -> Bool = { false },
        log: @escaping (String) -> Void = { _ in }
    ) {
        self.accountProvider = accountProvider
        self.keyStore = keyStore
        self.biometrics = biometrics
        self.allowPasswordFallbackProvider = allowPasswordFallbackProvider
        self.log = log
    }

    public func handleEnvelope(_ envelope: [String: Any]) async -> [[String: Any]] {
        guard let appId = envelope["appId"] as? String else {
            return []
        }

        if let messageDict = envelope["message"] as? [String: Any] {
            return await handleMessageDict(messageDict, appId: appId)
        }

        if let encryptedString = envelope["encryptedString"] as? String {
            return await handleEncryptedString(encryptedString, appId: appId)
        }

        return []
    }

    private func handleMessageDict(_ message: [String: Any], appId: String) async -> [[String: Any]] {
        if let encryptedString = message["encryptedString"] as? String {
            return await handleEncryptedString(encryptedString, appId: appId)
        }

        guard let command = message["command"] as? String else {
            return []
        }

        switch command {
        case "setupEncryption":
            guard let publicKeyB64 = message["publicKey"] as? String else {
                return []
            }
            let secret = BitwardenCrypto.randomBytes(count: 64)
            do {
                let encryptedSecret = try BitwardenCrypto.rsaEncryptOAEP_SHA1(
                    data: secret,
                    spkiPublicKeyBase64: publicKeyB64
                )
                sharedSecretsByAppId[appId] = secret
                return [[
                    "appId": appId,
                    "command": "setupEncryption",
                    "sharedSecret": encryptedSecret.base64EncodedString(),
                ]]
            } catch {
                log("Legacy setupEncryption failed: \(error)")
                return []
            }

        case "version":
            return [[
                "appId": appId,
                "command": "version",
                "version": 2,
            ]]

        default:
            return []
        }
    }

    private func handleEncryptedString(_ encString: String, appId: String) async -> [[String: Any]] {
        guard let sharedSecret = sharedSecretsByAppId[appId] else {
            return [[
                "appId": appId,
                "command": "invalidateEncryption",
            ]]
        }

        let decryptedData: Data
        do {
            decryptedData = try BitwardenCrypto.decryptAes256CbcHmac(
                encStringString: encString,
                key64: sharedSecret
            )
        } catch {
            log("Legacy message decryption failed: \(error)")
            return [[
                "appId": appId,
                "command": "invalidateEncryption",
            ]]
        }

        guard let payload = try? JSONSerialization.jsonObject(with: decryptedData) as? [String: Any],
              let command = payload["command"] as? String else {
            return []
        }

        let messageId = payload["messageId"]
        let timestamp = Int64(Date().timeIntervalSince1970 * 1000)
        var replyPayload: [String: Any] = [
            "command": command,
            "timestamp": timestamp,
        ]
        if let messageId {
            replyPayload["messageId"] = messageId
        }

        switch command {
        case "getBiometricsStatus":
            let hw = biometrics.hardwareStatus(allowPasswordFallback: allowPasswordFallbackProvider())
            replyPayload["response"] = (hw == .available) ? 0 : 2

        case "getBiometricsStatusForUser":
            let userId = payload["userId"] as? String
            replyPayload["response"] = legacyBiometricsStatus(forUserId: userId)

        case "authenticateWithBiometrics":
            let ok = await biometrics.authenticate(
                reason: "Verify your identity for Bitwarden browser extension.",
                allowPasswordFallback: allowPasswordFallbackProvider()
            )
            replyPayload["response"] = ok

        case "biometricUnlock", "biometricUnlockForUser":
            let userId = (payload["userId"] as? String) ?? accountProvider().first?.userId
            if let keyB64 = await unlockUserKey(userId: userId) {
                replyPayload["response"] = "unlocked"
                replyPayload["keyB64"] = keyB64
                replyPayload["userKeyB64"] = keyB64
            } else {
                replyPayload["response"] = "not unlocked"
            }

        default:
            return []
        }

        guard let jsonBytes = try? JSONSerialization.data(withJSONObject: replyPayload),
              let encryptedReply = try? BitwardenCrypto.encryptAes256CbcHmac(plaintext: jsonBytes, key64: sharedSecret) else {
            return []
        }

        return [[
            "appId": appId,
            "command": command,
            "message": [
                "encryptedString": encryptedReply.serialized,
                "encryptionType": encryptedReply.type,
                "data": encryptedReply.ciphertext.base64EncodedString(),
                "iv": encryptedReply.iv.base64EncodedString(),
                "mac": (encryptedReply.mac ?? Data()).base64EncodedString(),
            ],
        ]]
    }

    private func legacyBiometricsStatus(forUserId userId: String?) -> Int {
        if biometrics.hardwareStatus(allowPasswordFallback: allowPasswordFallbackProvider()) == .unavailable {
            return 2 // HardwareUnavailable
        }
        guard let userId = userId?.lowercased(),
              let account = accountProvider().first(where: { $0.userId.lowercased() == userId }),
              account.biometricEnabled,
              keyStore.hasUserKey(forUserId: userId) else {
            return 7 // NotEnabledInConnectedDesktopApp
        }
        return 0 // Available
    }

    private func unlockUserKey(userId: String?) async -> String? {
        guard let userId = userId?.lowercased(),
              let account = accountProvider().first(where: { $0.userId.lowercased() == userId }),
              account.biometricEnabled,
              keyStore.hasUserKey(forUserId: userId) else {
            return nil
        }

        let authed = await biometrics.authenticate(
            reason: "Unlock Bitwarden vault (\(account.email))",
            allowPasswordFallback: allowPasswordFallbackProvider()
        )
        guard authed, var keyData = try? keyStore.loadUserKey(forUserId: userId) else {
            return nil
        }
        defer { SecureBytes.wipe(&keyData) }
        return keyData.base64EncodedString()
    }
}
