import Foundation

/// Bitwarden authentication client implementing `/accounts/prelogin`, `/connect/token`,
/// two-factor authentication handling, and User Key decryption.
public final class BitwardenAuthClient {
    public enum TwoFactorProvider: Int, CaseIterable, Codable, Sendable {
        case authenticator = 0
        case email = 1
        case duo = 2
        case yubikey = 3
        case u2f = 4
        case remember = 5
        case organizationDuo = 6
        case webAuthn = 7
        case recoveryCode = 8

        public var displayName: String {
            switch self {
            case .authenticator: return "Authenticator App (TOTP)"
            case .email: return "Email"
            case .duo: return "Duo"
            case .yubikey: return "YubiKey"
            case .u2f: return "FIDO U2F"
            case .remember: return "Remember"
            case .organizationDuo: return "Duo (Organization)"
            case .webAuthn: return "FIDO2 WebAuthn"
            case .recoveryCode: return "Recovery Code"
            }
        }
    }

    public struct TwoFactorPrompt: Equatable, Sendable {
        public let providers: [TwoFactorProvider]
        public let emailHint: String?
        public let ssoEmail2faSessionToken: String?

        public init(providers: [TwoFactorProvider], emailHint: String?, ssoEmail2faSessionToken: String?) {
            self.providers = providers
            self.emailHint = emailHint
            self.ssoEmail2faSessionToken = ssoEmail2faSessionToken
        }
    }

    public struct TwoFactorInput: Equatable, Sendable {
        public let provider: TwoFactorProvider
        public let token: String
        public let remember: Bool

        public init(provider: TwoFactorProvider, token: String, remember: Bool = true) {
            self.provider = provider
            self.token = token
            self.remember = remember
        }
    }

    public struct LoginSuccess: Equatable {
        public let userId: String
        public let email: String
        public let userKey: Data
        public let server: ServerConfig

        public init(userId: String, email: String, userKey: Data, server: ServerConfig) {
            self.userId = userId
            self.email = email
            self.userKey = userKey
            self.server = server
        }
    }

    public enum LoginOutcome {
        case authenticated(LoginSuccess)
        case twoFactorRequired(TwoFactorPrompt)
    }

    public enum AuthError: Error, LocalizedError, Equatable {
        case invalidServerURL(String)
        case httpError(statusCode: Int, message: String)
        case invalidResponse(String)
        case newDeviceVerificationRequired
        case missingUserKey
        case cryptoError(String)

        public var errorDescription: String? {
            switch self {
            case .invalidServerURL(let s):
                return "Invalid server URL: \(s)"
            case .httpError(let status, let msg):
                return "Server error (\(status)): \(msg)"
            case .invalidResponse(let msg):
                return "Invalid server response: \(msg)"
            case .newDeviceVerificationRequired:
                return "New device verification required by server (check your email for a verification code)."
            case .missingUserKey:
                return "Server response did not include an encrypted User Key (Key Connector / SSO-only accounts without master password are not supported)."
            case .cryptoError(let msg):
                return msg
            }
        }
    }

    private let session: URLSession
    private let deviceIdentifier: String
    private static let clientVersion = "2026.11.0"

    public init(
        deviceIdentifier: String,
        session: URLSession = .shared
    ) {
        self.deviceIdentifier = deviceIdentifier
        self.session = session
    }

    // MARK: - Prelogin

    public func prelogin(email: String, server: ServerConfig) async throws -> BitwardenCrypto.KdfConfig {
        guard let url = URL(string: "\(server.identityURL)/accounts/prelogin") else {
            throw AuthError.invalidServerURL(server.identityURL)
        }

        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("desktop", forHTTPHeaderField: "Bitwarden-Client-Name")
        request.setValue(Self.clientVersion, forHTTPHeaderField: "Bitwarden-Client-Version")
        request.setValue("2", forHTTPHeaderField: "Device-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject: ["email": email])

        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw AuthError.invalidResponse("Non-HTTP response from prelogin")
        }
        guard (200..<300).contains(http.statusCode) else {
            throw AuthError.httpError(statusCode: http.statusCode, message: Self.extractErrorMessage(from: data) ?? "Prelogin failed")
        }

        return try Self.parsePreloginResponse(data)
    }

    /// Parses Bitwarden `/accounts/prelogin` JSON supporting both camelCase and PascalCase keys.
    public static func parsePreloginResponse(_ data: Data) throws -> BitwardenCrypto.KdfConfig {
        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw AuthError.invalidResponse("Prelogin payload is not a JSON object")
        }

        let kdfType = (json["kdf"] as? Int) ?? (json["Kdf"] as? Int) ?? 0
        let iterations = (json["kdfIterations"] as? Int) ?? (json["KdfIterations"] as? Int) ?? 600_000

        switch kdfType {
        case 0:
            return .pbkdf2(iterations: iterations)
        case 1:
            let memory = (json["kdfMemory"] as? Int) ?? (json["KdfMemory"] as? Int) ?? 64
            let parallelism = (json["kdfParallelism"] as? Int) ?? (json["KdfParallelism"] as? Int) ?? 4
            return .argon2id(iterations: iterations, memoryMiB: memory, parallelism: parallelism)
        default:
            throw AuthError.invalidResponse("Unsupported KDF type: \(kdfType)")
        }
    }

    // MARK: - Login

    public func login(
        email: String,
        password: String,
        server: ServerConfig,
        twoFactor: TwoFactorInput? = nil
    ) async throws -> LoginOutcome {
        let normalizedEmail = BitwardenCrypto.normalizeEmail(email)
        let kdf = try await prelogin(email: normalizedEmail, server: server)

        // Run potentially expensive KDF (e.g., Argon2id) off the cooperative main actor.
        var masterKey: Data
        let masterPasswordHash: String
        do {
            (masterKey, masterPasswordHash) = try await Task.detached(priority: .userInitiated) {
                let mk = try BitwardenCrypto.deriveMasterKey(password: password, email: normalizedEmail, kdf: kdf)
                let hash = try BitwardenCrypto.deriveMasterPasswordHash(masterKey: mk, password: password, purpose: .serverAuthorization)
                return (mk, hash)
            }.value
        } catch {
            throw AuthError.cryptoError(error.localizedDescription)
        }
        defer { SecureBytes.wipe(&masterKey) }

        guard let url = URL(string: "\(server.identityURL)/connect/token") else {
            throw AuthError.invalidServerURL(server.identityURL)
        }

        var params: [(String, String)] = [
            ("grant_type", "password"),
            ("username", normalizedEmail),
            ("password", masterPasswordHash),
            ("scope", "api offline_access"),
            ("client_id", "desktop"),
            ("deviceType", "2"),
            ("deviceIdentifier", deviceIdentifier),
            ("deviceName", "macos"),
        ]
        if let twoFactor {
            params.append(("twoFactorToken", twoFactor.token.trimmingCharacters(in: .whitespacesAndNewlines)))
            params.append(("twoFactorProvider", String(twoFactor.provider.rawValue)))
            params.append(("twoFactorRemember", twoFactor.remember ? "1" : "0"))
        }

        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded; charset=utf-8", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
        request.setValue("no-cache", forHTTPHeaderField: "Pragma")
        request.setValue(Self.base64URLEncode(Data(normalizedEmail.utf8)), forHTTPHeaderField: "Auth-Email")
        request.setValue("desktop", forHTTPHeaderField: "Bitwarden-Client-Name")
        request.setValue(Self.clientVersion, forHTTPHeaderField: "Bitwarden-Client-Version")
        request.setValue("2", forHTTPHeaderField: "Device-Type")
        request.httpBody = Data(Self.formURLEncode(params).utf8)

        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw AuthError.invalidResponse("Non-HTTP response from /connect/token")
        }

        if (200..<300).contains(http.statusCode) {
            return try Self.parseSuccessTokenResponse(
                data,
                email: normalizedEmail,
                masterKey: masterKey,
                server: server
            )
        }

        if http.statusCode == 400, let twoFactorPrompt = Self.parseTwoFactorPrompt(data) {
            return .twoFactorRequired(twoFactorPrompt)
        }

        if let rawText = String(data: data, encoding: .utf8),
           rawText.localizedCaseInsensitiveContains("new device verification") {
            throw AuthError.newDeviceVerificationRequired
        }

        let message = Self.extractErrorMessage(from: data) ?? "Login failed"
        throw AuthError.httpError(statusCode: http.statusCode, message: message)
    }

    /// Requests Bitwarden to send a 2FA verification code to the user's email.
    public func sendTwoFactorEmail(
        email: String,
        password: String,
        server: ServerConfig
    ) async throws {
        let normalizedEmail = BitwardenCrypto.normalizeEmail(email)
        let kdf = try await prelogin(email: normalizedEmail, server: server)
        var masterKey = try BitwardenCrypto.deriveMasterKey(password: password, email: normalizedEmail, kdf: kdf)
        defer { SecureBytes.wipe(&masterKey) }
        let masterPasswordHash = try BitwardenCrypto.deriveMasterPasswordHash(masterKey: masterKey, password: password, purpose: .serverAuthorization)

        guard let url = URL(string: "\(server.apiURL)/two-factor/send-email-login") else {
            throw AuthError.invalidServerURL(server.apiURL)
        }

        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue("desktop", forHTTPHeaderField: "Bitwarden-Client-Name")
        request.setValue(Self.clientVersion, forHTTPHeaderField: "Bitwarden-Client-Version")
        request.setValue("2", forHTTPHeaderField: "Device-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject: [
            "email": normalizedEmail,
            "masterPasswordHash": masterPasswordHash,
        ])

        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw AuthError.invalidResponse("Non-HTTP response from send-email-login")
        }
        guard (200..<300).contains(http.statusCode) else {
            throw AuthError.httpError(
                statusCode: http.statusCode,
                message: Self.extractErrorMessage(from: data) ?? "Failed to send 2FA email"
            )
        }
    }

    // MARK: - Response Parsing Helpers

    public static func parseSuccessTokenResponse(
        _ data: Data,
        email: String,
        masterKey: Data,
        server: ServerConfig
    ) throws -> LoginOutcome {
        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let accessToken = json["access_token"] as? String else {
            throw AuthError.invalidResponse("Missing access_token in token response")
        }

        let userId = try extractUserIdFromJWT(accessToken)

        let encryptedKey: String? =
            (json["Key"] as? String) ??
            (json["key"] as? String) ??
            (((json["UserDecryptionOptions"] as? [String: Any])?["MasterPasswordUnlock"] as? [String: Any])?["MasterKeyEncryptedUserKey"] as? String) ??
            (((json["userDecryptionOptions"] as? [String: Any])?["masterPasswordUnlock"] as? [String: Any])?["masterKeyEncryptedUserKey"] as? String)

        guard let encryptedKey, !encryptedKey.isEmpty else {
            throw AuthError.missingUserKey
        }

        let userKey: Data
        do {
            userKey = try BitwardenCrypto.decryptUserKey(masterKey: masterKey, encryptedUserKey: encryptedKey)
        } catch {
            throw AuthError.cryptoError("Failed to decrypt User Key: \(error.localizedDescription)")
        }

        return .authenticated(LoginSuccess(userId: userId, email: email, userKey: userKey, server: server))
    }

    public static func parseTwoFactorPrompt(_ data: Data) -> TwoFactorPrompt? {
        guard let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            return nil
        }

        let providersDict = (json["TwoFactorProviders2"] as? [String: Any]) ?? (json["twoFactorProviders2"] as? [String: Any])
        var providers: [TwoFactorProvider] = []
        var emailHint: String?

        if let providersDict {
            for (key, value) in providersDict {
                if let intKey = Int(key), let provider = TwoFactorProvider(rawValue: intKey) {
                    providers.append(provider)
                    if provider == .email, let info = value as? [String: Any] {
                        emailHint = (info["Email"] as? String) ?? (info["email"] as? String)
                    }
                }
            }
        } else if let list = (json["TwoFactorProviders"] as? [Any]) ?? (json["twoFactorProviders"] as? [Any]) {
            for item in list {
                if let intVal = item as? Int, let provider = TwoFactorProvider(rawValue: intVal) {
                    providers.append(provider)
                } else if let strVal = item as? String, let intVal = Int(strVal), let provider = TwoFactorProvider(rawValue: intVal) {
                    providers.append(provider)
                }
            }
        }

        guard !providers.isEmpty else {
            return nil
        }
        providers.sort { $0.rawValue < $1.rawValue }
        let ssoToken = (json["SsoEmail2faSessionToken"] as? String) ?? (json["ssoEmail2faSessionToken"] as? String)
        return TwoFactorPrompt(providers: providers, emailHint: emailHint, ssoEmail2faSessionToken: ssoToken)
    }

    /// Extracts the `sub` UUID claim from an OAuth2 JWT `access_token`.
    public static func extractUserIdFromJWT(_ jwt: String) throws -> String {
        let segments = jwt.split(separator: ".")
        guard segments.count >= 2 else {
            throw AuthError.invalidResponse("Invalid JWT access_token format")
        }
        guard let payloadData = base64URLDecode(String(segments[1])),
              let payload = try? JSONSerialization.jsonObject(with: payloadData) as? [String: Any],
              let sub = payload["sub"] as? String,
              !sub.isEmpty else {
            throw AuthError.invalidResponse("JWT access_token missing 'sub' claim")
        }
        return sub.lowercased()
    }

    public static func extractErrorMessage(from data: Data) -> String? {
        guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            let text = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines)
            return (text?.isEmpty == false) ? text : nil
        }

        if let errorModel = (json["ErrorModel"] as? [String: Any]) ?? (json["errorModel"] as? [String: Any]),
           let msg = (errorModel["Message"] as? String) ?? (errorModel["message"] as? String),
           !msg.isEmpty {
            return msg
        }
        if let desc = json["error_description"] as? String, !desc.isEmpty {
            return desc
        }
        if let msg = (json["Message"] as? String) ?? (json["message"] as? String), !msg.isEmpty {
            return msg
        }
        if let err = json["error"] as? String, !err.isEmpty {
            return err
        }
        return nil
    }

    public static func base64URLDecode(_ input: String) -> Data? {
        var b64 = input
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = b64.count % 4
        if remainder > 0 {
            b64.append(String(repeating: "=", count: 4 - remainder))
        }
        return Data(base64Encoded: b64)
    }

    public static func base64URLEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private static func formURLEncode(_ pairs: [(String, String)]) -> String {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        return pairs.map { key, value in
            let k = key.addingPercentEncoding(withAllowedCharacters: allowed) ?? key
            let v = value.addingPercentEncoding(withAllowedCharacters: allowed) ?? value
            return "\(k)=\(v)"
        }.joined(separator: "&")
    }
}
