import CommonCrypto
import CryptoKit
import Foundation
import Security

/// Bitwarden cryptographic primitives aligned with `bitwarden-crypto`:
/// - PBKDF2-HMAC-SHA256 & Argon2id master key derivation
/// - Master password hash derivation (PBKDF2 rounds = 1 server / 2 local)
/// - HKDF-Expand ("enc" / "mac") master key stretching
/// - EncString parsing, encryption, and decryption (Type 0 AES-256-CBC & Type 2 AES-256-CBC-HMAC-SHA256)
/// - RSA-OAEP-SHA1 SPKI public key encryption (for legacy native messaging `setupEncryption`)
public enum BitwardenCrypto {
    public enum CryptoError: Error, LocalizedError, Equatable {
        case invalidKdfParameters(String)
        case pbkdf2Failed(Int32)
        case invalidKeyLength
        case invalidEncString
        case unsupportedEncType(Int)
        case macMismatch
        case aesOperationFailed(Int32)
        case invalidPublicKey
        case rsaEncryptionFailed(String)

        public var errorDescription: String? {
            switch self {
            case .invalidKdfParameters(let msg):
                return "Invalid KDF parameters: \(msg)"
            case .pbkdf2Failed(let code):
                return "PBKDF2 key derivation failed (code \(code))"
            case .invalidKeyLength:
                return "Invalid symmetric key length"
            case .invalidEncString:
                return "Invalid Bitwarden EncString format"
            case .unsupportedEncType(let t):
                return "Unsupported EncString type: \(t)"
            case .macMismatch:
                return "EncString HMAC verification failed (wrong password or tampered data)"
            case .aesOperationFailed(let code):
                return "AES-CBC operation failed (code \(code))"
            case .invalidPublicKey:
                return "Invalid RSA SPKI public key"
            case .rsaEncryptionFailed(let msg):
                return "RSA-OAEP encryption failed: \(msg)"
            }
        }
    }

    public enum KdfConfig: Codable, Equatable, Sendable {
        case pbkdf2(iterations: Int)
        case argon2id(iterations: Int, memoryMiB: Int, parallelism: Int)
    }

    public enum HashPurpose: UInt32 {
        case serverAuthorization = 1
        case localAuthorization = 2
    }

    public struct EncString: Equatable, Sendable {
        public let type: Int
        public let iv: Data
        public let ciphertext: Data
        public let mac: Data?

        public init(type: Int, iv: Data, ciphertext: Data, mac: Data?) {
            self.type = type
            self.iv = iv
            self.ciphertext = ciphertext
            self.mac = mac
        }

        public init(parsing string: String) throws {
            let dotParts = string.split(separator: ".", maxSplits: 1, omittingEmptySubsequences: false)
            guard dotParts.count == 2, let typeVal = Int(dotParts[0]) else {
                throw CryptoError.invalidEncString
            }
            let pipeParts = dotParts[1].split(separator: "|", omittingEmptySubsequences: false)
            switch typeVal {
            case 0:
                guard pipeParts.count == 2,
                      let iv = Data(base64Encoded: String(pipeParts[0])),
                      let ct = Data(base64Encoded: String(pipeParts[1])) else {
                    throw CryptoError.invalidEncString
                }
                self.init(type: 0, iv: iv, ciphertext: ct, mac: nil)
            case 2:
                guard pipeParts.count == 3,
                      let iv = Data(base64Encoded: String(pipeParts[0])),
                      let ct = Data(base64Encoded: String(pipeParts[1])),
                      let mac = Data(base64Encoded: String(pipeParts[2])) else {
                    throw CryptoError.invalidEncString
                }
                self.init(type: 2, iv: iv, ciphertext: ct, mac: mac)
            default:
                throw CryptoError.unsupportedEncType(typeVal)
            }
        }

        public var serialized: String {
            let base = "\(type).\(iv.base64EncodedString())|\(ciphertext.base64EncodedString())"
            if let mac {
                return "\(base)|\(mac.base64EncodedString())"
            }
            return base
        }
    }

    // MARK: - Key Derivation

    /// Normalizes email for KDF salt (`email.trim().to_lowercase()`).
    public static func normalizeEmail(_ email: String) -> String {
        email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    /// Derives the 32-byte Master Key from password, email, and KDF settings.
    public static func deriveMasterKey(
        password: String,
        email: String,
        kdf: KdfConfig
    ) throws -> Data {
        var passwordBytes = Data(password.utf8)
        defer { SecureBytes.wipe(&passwordBytes) }
        let normalizedEmail = normalizeEmail(email)
        let saltBytes = Data(normalizedEmail.utf8)
        return try deriveKdfKey(secret: passwordBytes, salt: saltBytes, kdf: kdf)
    }

    /// Raw KDF helper matching `KdfDerivedKeyMaterial::derive_kdf_key`.
    public static func deriveKdfKey(
        secret: Data,
        salt: Data,
        kdf: KdfConfig
    ) throws -> Data {
        switch kdf {
        case .pbkdf2(let iterations):
            guard iterations >= 5000 else {
                throw CryptoError.invalidKdfParameters("PBKDF2 iterations must be >= 5000")
            }
            return try pbkdf2Sha256(password: secret, salt: salt, rounds: UInt32(iterations), length: 32)

        case .argon2id(let iterations, let memoryMiB, let parallelism):
            guard memoryMiB >= 16, iterations >= 2, parallelism >= 1 else {
                throw CryptoError.invalidKdfParameters("Argon2id requires memory >= 16 MiB, iterations >= 2, parallelism >= 1")
            }
            // Bitwarden hashes the UTF-8 email salt with SHA-256 before passing to Argon2id.
            let saltHash = Data(SHA256.hash(data: salt))
            return try Argon2id.derive(
                password: secret,
                salt: saltHash,
                iterations: iterations,
                memoryKiB: memoryMiB * 1024,
                parallelism: parallelism,
                tagLength: 32
            )
        }
    }

    /// Derives the Base64 master password hash sent to Bitwarden Identity `/connect/token`.
    public static func deriveMasterPasswordHash(
        masterKey: Data,
        password: String,
        purpose: HashPurpose = .serverAuthorization
    ) throws -> String {
        guard masterKey.count == 32 else {
            throw CryptoError.invalidKeyLength
        }
        var passwordBytes = Data(password.utf8)
        defer { SecureBytes.wipe(&passwordBytes) }
        let hash = try pbkdf2Sha256(
            password: masterKey,
            salt: passwordBytes,
            rounds: purpose.rawValue,
            length: 32
        )
        return hash.base64EncodedString()
    }

    /// Stretches the 32-byte Master Key via RFC 5869 HKDF-Expand (no Extract step) into 64 bytes (`encKey || macKey`).
    public static func stretchMasterKey(_ masterKey: Data) throws -> (encKey: Data, macKey: Data) {
        guard masterKey.count == 32 else {
            throw CryptoError.invalidKeyLength
        }
        let encKey = hkdfExpandSingleBlock(prk: masterKey, info: Data("enc".utf8))
        let macKey = hkdfExpandSingleBlock(prk: masterKey, info: Data("mac".utf8))
        return (encKey, macKey)
    }

    /// Decrypts the server-provided protected User Key (`EncString` type 0 or 2) using the 32-byte Master Key.
    public static func decryptUserKey(masterKey: Data, encryptedUserKey: String) throws -> Data {
        guard masterKey.count == 32 else {
            throw CryptoError.invalidKeyLength
        }
        let encString = try EncString(parsing: encryptedUserKey)
        let decrypted: Data
        switch encString.type {
        case 0:
            decrypted = try aes256CbcDecrypt(ciphertext: encString.ciphertext, key: masterKey, iv: encString.iv)
        case 2:
            var (encKey, macKey) = try stretchMasterKey(masterKey)
            defer {
                SecureBytes.wipe(&encKey)
                SecureBytes.wipe(&macKey)
            }
            decrypted = try decryptEncStringType2(encString, encKey: encKey, macKey: macKey)
        default:
            throw CryptoError.unsupportedEncType(encString.type)
        }

        // Standard Bitwarden user keys are 64 bytes (32B encKey + 32B macKey).
        guard decrypted.count == 64 || decrypted.count == 32 else {
            throw CryptoError.invalidKeyLength
        }
        return decrypted
    }

    // MARK: - EncString Encrypt / Decrypt

    /// Decrypts a Type 2 (`2.iv|ct|mac`) `EncString` using a 64-byte (`encKey || macKey`) symmetric key.
    public static func decryptAes256CbcHmac(encStringString: String, key64: Data) throws -> Data {
        guard key64.count == 64 else {
            throw CryptoError.invalidKeyLength
        }
        let encString = try EncString(parsing: encStringString)
        guard encString.type == 2 else {
            throw CryptoError.unsupportedEncType(encString.type)
        }
        return try decryptEncStringType2(
            encString,
            encKey: Data(key64.prefix(32)),
            macKey: Data(key64.suffix(32))
        )
    }

    /// Encrypts `plaintext` into a Type 2 (`2.iv|ct|mac`) `EncString` using a 64-byte symmetric key.
    public static func encryptAes256CbcHmac(plaintext: Data, key64: Data) throws -> EncString {
        guard key64.count == 64 else {
            throw CryptoError.invalidKeyLength
        }
        let encKey = Data(key64.prefix(32))
        let macKey = Data(key64.suffix(32))
        let iv = randomBytes(count: 16)
        let ciphertext = try aes256CbcEncrypt(plaintext: plaintext, key: encKey, iv: iv)

        var macInput = Data(capacity: iv.count + ciphertext.count)
        macInput.append(iv)
        macInput.append(ciphertext)
        let mac = Data(HMAC<SHA256>.authenticationCode(for: macInput, using: SymmetricKey(data: macKey)))

        return EncString(type: 2, iv: iv, ciphertext: ciphertext, mac: mac)
    }

    private static func decryptEncStringType2(_ enc: EncString, encKey: Data, macKey: Data) throws -> Data {
        guard let mac = enc.mac, enc.iv.count == 16, mac.count == 32 else {
            throw CryptoError.invalidEncString
        }
        var macInput = Data(capacity: enc.iv.count + enc.ciphertext.count)
        macInput.append(enc.iv)
        macInput.append(enc.ciphertext)
        let computed = Data(HMAC<SHA256>.authenticationCode(for: macInput, using: SymmetricKey(data: macKey)))
        guard SecureBytes.constantTimeEqual(computed, mac) else {
            throw CryptoError.macMismatch
        }
        return try aes256CbcDecrypt(ciphertext: enc.ciphertext, key: encKey, iv: enc.iv)
    }

    // MARK: - RSA-OAEP-SHA1 (Legacy Native Messaging setupEncryption)

    /// Encrypts `data` using RSA-OAEP-SHA1 with a Base64-encoded SubjectPublicKeyInfo (SPKI) RSA public key.
    public static func rsaEncryptOAEP_SHA1(data: Data, spkiPublicKeyBase64: String) throws -> Data {
        guard let spkiData = Data(base64Encoded: spkiPublicKeyBase64) else {
            throw CryptoError.invalidPublicKey
        }
        let pkcs1Data = try extractPKCS1FromSPKI(spkiData)

        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
        ]
        var error: Unmanaged<CFError>?
        guard let secKey = SecKeyCreateWithData(pkcs1Data as CFData, attributes as CFDictionary, &error) else {
            let desc = error?.takeRetainedValue().localizedDescription ?? "SecKeyCreateWithData failed"
            throw CryptoError.rsaEncryptionFailed(desc)
        }

        guard let encrypted = SecKeyCreateEncryptedData(
            secKey,
            .rsaEncryptionOAEPSHA1,
            data as CFData,
            &error
        ) as Data? else {
            let desc = error?.takeRetainedValue().localizedDescription ?? "SecKeyCreateEncryptedData failed"
            throw CryptoError.rsaEncryptionFailed(desc)
        }

        return encrypted
    }

    /// Parses an ASN.1 DER SubjectPublicKeyInfo sequence and returns the wrapped PKCS#1 RSAPublicKey bytes.
    /// If the input is already a raw PKCS#1 RSAPublicKey sequence, returns it as-is.
    public static func extractPKCS1FromSPKI(_ der: Data) throws -> Data {
        let bytes = [UInt8](der)
        var idx = 0

        func readTagAndLength() throws -> (tag: UInt8, length: Int) {
            guard idx < bytes.count else { throw CryptoError.invalidPublicKey }
            let tag = bytes[idx]
            idx += 1
            guard idx < bytes.count else { throw CryptoError.invalidPublicKey }
            let lenByte = bytes[idx]
            idx += 1
            if lenByte & 0x80 == 0 {
                return (tag, Int(lenByte))
            }
            let numLenBytes = Int(lenByte & 0x7F)
            guard numLenBytes > 0, numLenBytes <= 4, idx + numLenBytes <= bytes.count else {
                throw CryptoError.invalidPublicKey
            }
            var length = 0
            for _ in 0..<numLenBytes {
                length = (length << 8) | Int(bytes[idx])
                idx += 1
            }
            return (tag, length)
        }

        let outer = try readTagAndLength()
        guard outer.tag == 0x30, idx + outer.length <= bytes.count else {
            throw CryptoError.invalidPublicKey
        }
        let firstElementIdx = idx
        let first = try readTagAndLength()
        if first.tag == 0x02 {
            // Already PKCS#1 RSAPublicKey (SEQUENCE { INTEGER modulus, INTEGER exponent })
            return der
        }
        // Expect AlgorithmIdentifier SEQUENCE (0x30) followed by BIT STRING (0x03)
        guard first.tag == 0x30, idx + first.length <= bytes.count else {
            idx = firstElementIdx
            throw CryptoError.invalidPublicKey
        }
        idx += first.length

        let bitString = try readTagAndLength()
        guard bitString.tag == 0x03, bitString.length >= 2, idx + bitString.length <= bytes.count else {
            throw CryptoError.invalidPublicKey
        }
        // First byte of BIT STRING is unused bits count (must be 0)
        guard bytes[idx] == 0x00 else {
            throw CryptoError.invalidPublicKey
        }
        let start = idx + 1
        let end = idx + bitString.length
        return Data(bytes[start..<end])
    }

    // MARK: - Low-level Helpers

    public static func randomBytes(count: Int) -> Data {
        var bytes = [UInt8](repeating: 0, count: count)
        let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        precondition(status == errSecSuccess, "SecRandomCopyBytes failed with \(status)")
        return Data(bytes)
    }

    public static func pbkdf2Sha256(
        password: Data,
        salt: Data,
        rounds: UInt32,
        length: Int
    ) throws -> Data {
        var derived = Data(count: length)
        let status = derived.withUnsafeMutableBytes { derivedPtr in
            password.withUnsafeBytes { passPtr in
                salt.withUnsafeBytes { saltPtr in
                    let passBase = passPtr.bindMemory(to: Int8.self).baseAddress
                    let saltBase = saltPtr.bindMemory(to: UInt8.self).baseAddress
                    let outBase = derivedPtr.bindMemory(to: UInt8.self).baseAddress
                    return CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        passBase,
                        password.count,
                        saltBase,
                        salt.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        rounds,
                        outBase,
                        length
                    )
                }
            }
        }
        guard status == kCCSuccess else {
            throw CryptoError.pbkdf2Failed(status)
        }
        return derived
    }

    private static func hkdfExpandSingleBlock(prk: Data, info: Data) -> Data {
        var input = Data(capacity: info.count + 1)
        input.append(info)
        input.append(0x01)
        return Data(HMAC<SHA256>.authenticationCode(for: input, using: SymmetricKey(data: prk)))
    }

    private static func aes256CbcEncrypt(plaintext: Data, key: Data, iv: Data) throws -> Data {
        try aes256CbcCrypt(operation: CCOperation(kCCEncrypt), data: plaintext, key: key, iv: iv)
    }

    private static func aes256CbcDecrypt(ciphertext: Data, key: Data, iv: Data) throws -> Data {
        try aes256CbcCrypt(operation: CCOperation(kCCDecrypt), data: ciphertext, key: key, iv: iv)
    }

    private static func aes256CbcCrypt(
        operation: CCOperation,
        data: Data,
        key: Data,
        iv: Data
    ) throws -> Data {
        guard key.count == kCCKeySizeAES256, iv.count == kCCBlockSizeAES128 else {
            throw CryptoError.invalidKeyLength
        }
        let bufferSize = data.count + kCCBlockSizeAES128
        var outBytes = Data(count: bufferSize)
        var outLength = 0

        let status = outBytes.withUnsafeMutableBytes { outPtr in
            data.withUnsafeBytes { dataPtr in
                key.withUnsafeBytes { keyPtr in
                    iv.withUnsafeBytes { ivPtr in
                        CCCrypt(
                            operation,
                            CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(kCCOptionPKCS7Padding),
                            keyPtr.baseAddress,
                            key.count,
                            ivPtr.baseAddress,
                            dataPtr.baseAddress,
                            data.count,
                            outPtr.baseAddress,
                            bufferSize,
                            &outLength
                        )
                    }
                }
            }
        }
        guard status == kCCSuccess else {
            throw CryptoError.aesOperationFailed(status)
        }
        outBytes.removeSubrange(outLength..<outBytes.count)
        return outBytes
    }
}
