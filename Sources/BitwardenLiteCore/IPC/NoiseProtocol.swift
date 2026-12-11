import CryptoKit
import Foundation

/// Noise NN protocol implementation strictly matching `snow v0.10.0` + `bitwarden-ipc`.
///
/// Supported ciphersuites:
/// - `Noise_NN_P256_AESGCM_SHA256` (default in bitwarden-ipc)
/// - `Noise_NN_25519_AESGCM_SHA256`
/// - `Noise_NN_25519_ChaChaPoly_BLAKE2s`
public enum NoiseProtocol {
    public enum CipherSuite: String, CaseIterable, Sendable {
        case p256AesGcmSha256 = "Noise_NN_P256_AESGCM_SHA256"
        case curve25519AesGcmSha256 = "Noise_NN_25519_AESGCM_SHA256"
        case curve25519ChaChaPolyBlake2s = "Noise_NN_25519_ChaChaPoly_BLAKE2s"

        var dhPublicKeyLength: Int {
            switch self {
            case .p256AesGcmSha256: return 65 // Uncompressed SEC1 point (0x04 || X || Y)
            case .curve25519AesGcmSha256, .curve25519ChaChaPolyBlake2s: return 32
            }
        }

        var usesBlake2s: Bool {
            self == .curve25519ChaChaPolyBlake2s
        }

        var usesChaChaPoly: Bool {
            self == .curve25519ChaChaPolyBlake2s
        }
    }

    public enum NoiseError: Error, Equatable {
        case unsupportedCipherSuite(String)
        case invalidHandshakeMessage
        case dhFailed
        case invalidState
        case replayNonce(received: UInt64, expectedAfter: UInt64)
        case decryptionFailed
        case invalidKeyLength
    }

    // MARK: - SymmetricState (Noise Spec §5.2)

    private struct SymmetricState {
        let suite: CipherSuite
        var ck: Data
        var h: Data
        var k: Data?
        var n: UInt64 = 0

        init(suite: CipherSuite) {
            self.suite = suite
            let nameData = Data(suite.rawValue.utf8)
            // If protocol_name.len <= HASHLEN (32), zero-pad to 32 bytes; else Hash(protocol_name).
            if nameData.count <= 32 {
                var padded = nameData
                padded.append(Data(repeating: 0, count: 32 - nameData.count))
                self.h = padded
            } else {
                self.h = Self.hash(nameData, suite: suite)
            }
            self.ck = self.h
        }

        mutating func mixHash(_ data: Data) {
            var input = Data(capacity: h.count + data.count)
            input.append(h)
            input.append(data)
            h = Self.hash(input, suite: suite)
        }

        mutating func mixKey(_ inputKeyMaterial: Data) {
            let (newCK, tempK) = Self.hkdf2(chainingKey: ck, inputKeyMaterial: inputKeyMaterial, suite: suite)
            ck = newCK
            k = tempK
            n = 0
        }

        mutating func encryptAndHash(_ plaintext: Data) throws -> Data {
            let ciphertext: Data
            if let key = k {
                ciphertext = try Self.aeadEncrypt(key: key, nonce: n, ad: h, plaintext: plaintext, suite: suite)
                n &+= 1
            } else {
                ciphertext = plaintext
            }
            mixHash(ciphertext)
            return ciphertext
        }

        mutating func decryptAndHash(_ ciphertext: Data) throws -> Data {
            let plaintext: Data
            if let key = k {
                plaintext = try Self.aeadDecrypt(key: key, nonce: n, ad: h, ciphertext: ciphertext, suite: suite)
                n &+= 1
            } else {
                plaintext = ciphertext
            }
            mixHash(ciphertext)
            return plaintext
        }

        func split() -> (Data, Data) {
            Self.hkdf2(chainingKey: ck, inputKeyMaterial: Data(), suite: suite)
        }

        static func hash(_ data: Data, suite: CipherSuite) -> Data {
            if suite.usesBlake2s {
                return Blake2.blake2s(data, outputLength: 32)
            } else {
                return Data(SHA256.hash(data: data))
            }
        }

        static func hmac(_ key: Data, _ data: Data, suite: CipherSuite) -> Data {
            if suite.usesBlake2s {
                return Blake2.hmacBlake2s(key: key, data: data)
            } else {
                return Data(HMAC<SHA256>.authenticationCode(for: data, using: SymmetricKey(data: key)))
            }
        }

        static func hkdf2(chainingKey: Data, inputKeyMaterial: Data, suite: CipherSuite) -> (Data, Data) {
            let tempKey = hmac(chainingKey, inputKeyMaterial, suite: suite)
            let output1 = hmac(tempKey, Data([0x01]), suite: suite)
            var out2Input = Data(capacity: output1.count + 1)
            out2Input.append(output1)
            out2Input.append(0x02)
            let output2 = hmac(tempKey, out2Input, suite: suite)
            return (output1, output2)
        }

        static func aeadEncrypt(
            key: Data,
            nonce: UInt64,
            ad: Data,
            plaintext: Data,
            suite: CipherSuite
        ) throws -> Data {
            guard key.count == 32 else { throw NoiseError.invalidKeyLength }
            if suite.usesChaChaPoly {
                // Noise ChaChaPoly nonce: 4 zero bytes + 8-byte little-endian counter (matches snow)
                var nonceBytes = Data(repeating: 0, count: 12)
                var le = nonce.littleEndian
                withUnsafeBytes(of: &le) { nonceBytes.replaceSubrange(4..<12, with: $0) }
                let chachaNonce = try ChaChaPoly.Nonce(data: nonceBytes)
                let sealed = try ChaChaPoly.seal(plaintext, using: SymmetricKey(data: key), nonce: chachaNonce, authenticating: ad)
                var out = Data(capacity: sealed.ciphertext.count + sealed.tag.count)
                out.append(sealed.ciphertext)
                out.append(sealed.tag)
                return out
            } else {
                // Noise AESGCM nonce: 4 zero bytes + 8-byte big-endian counter (matches snow)
                var nonceBytes = Data(repeating: 0, count: 12)
                var be = nonce.bigEndian
                withUnsafeBytes(of: &be) { nonceBytes.replaceSubrange(4..<12, with: $0) }
                let gcmNonce = try AES.GCM.Nonce(data: nonceBytes)
                let sealed = try AES.GCM.seal(plaintext, using: SymmetricKey(data: key), nonce: gcmNonce, authenticating: ad)
                var out = Data(capacity: sealed.ciphertext.count + sealed.tag.count)
                out.append(sealed.ciphertext)
                out.append(sealed.tag)
                return out
            }
        }

        static func aeadDecrypt(
            key: Data,
            nonce: UInt64,
            ad: Data,
            ciphertext: Data,
            suite: CipherSuite
        ) throws -> Data {
            guard key.count == 32, ciphertext.count >= 16 else {
                throw NoiseError.decryptionFailed
            }
            let ct = Data(ciphertext.prefix(ciphertext.count - 16))
            let tag = Data(ciphertext.suffix(16))
            if suite.usesChaChaPoly {
                var nonceBytes = Data(repeating: 0, count: 12)
                var le = nonce.littleEndian
                withUnsafeBytes(of: &le) { nonceBytes.replaceSubrange(4..<12, with: $0) }
                let chachaNonce = try ChaChaPoly.Nonce(data: nonceBytes)
                let box = try ChaChaPoly.SealedBox(nonce: chachaNonce, ciphertext: ct, tag: tag)
                return try ChaChaPoly.open(box, using: SymmetricKey(data: key), authenticating: ad)
            } else {
                var nonceBytes = Data(repeating: 0, count: 12)
                var be = nonce.bigEndian
                withUnsafeBytes(of: &be) { nonceBytes.replaceSubrange(4..<12, with: $0) }
                let gcmNonce = try AES.GCM.Nonce(data: nonceBytes)
                let box = try AES.GCM.SealedBox(nonce: gcmNonce, ciphertext: ct, tag: tag)
                return try AES.GCM.open(box, using: SymmetricKey(data: key), authenticating: ad)
            }
        }
    }

    // MARK: - Ephemeral Keypair & DH

    private enum EphemeralKeyPair {
        case p256(P256.KeyAgreement.PrivateKey)
        case curve25519(Curve25519.KeyAgreement.PrivateKey)

        static func generate(for suite: CipherSuite) -> EphemeralKeyPair {
            switch suite {
            case .p256AesGcmSha256:
                return .p256(P256.KeyAgreement.PrivateKey())
            case .curve25519AesGcmSha256, .curve25519ChaChaPolyBlake2s:
                return .curve25519(Curve25519.KeyAgreement.PrivateKey())
            }
        }

        var publicKeyBytes: Data {
            switch self {
            case .p256(let key):
                return key.publicKey.x963Representation
            case .curve25519(let key):
                return key.publicKey.rawRepresentation
            }
        }

        func dh(remotePublicKey: Data) throws -> Data {
            switch self {
            case .p256(let priv):
                let remote = try P256.KeyAgreement.PublicKey(x963Representation: remotePublicKey)
                let shared = try priv.sharedSecretFromKeyAgreement(with: remote)
                // snow uses raw ECDH x-coordinate bytes (`dh_output.raw_secret_bytes()`), NOT HKDF.
                return shared.withUnsafeBytes { Data($0) }
            case .curve25519(let priv):
                let remote = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: remotePublicKey)
                let shared = try priv.sharedSecretFromKeyAgreement(with: remote)
                return shared.withUnsafeBytes { Data($0) }
            }
        }
    }

    // MARK: - Transport State

    /// Transport state after Noise NN handshake completes, mirroring `PersistentTransportState`.
    public struct TransportState {
        public let suite: CipherSuite
        private var sendKey: Data
        private var receiveKey: Data
        public private(set) var sendNonce: UInt64 = 0
        public private(set) var receiveNonce: UInt64 = 0

        init(suite: CipherSuite, sendKey: Data, receiveKey: Data) {
            self.suite = suite
            self.sendKey = sendKey
            self.receiveKey = receiveKey
        }

        public mutating func encrypt(_ plaintext: Data) throws -> (ciphertext: Data, nonce: UInt64) {
            let (nextNonce, overflow) = sendNonce.addingReportingOverflow(1)
            precondition(!overflow, "Noise send nonce overflow")
            sendNonce = nextNonce
            let ct = try SymmetricState.aeadEncrypt(
                key: sendKey,
                nonce: sendNonce,
                ad: Data(),
                plaintext: plaintext,
                suite: suite
            )
            return (ct, sendNonce)
        }

        public mutating func decrypt(ciphertext: Data, nonce: UInt64) throws -> Data {
            guard nonce > receiveNonce else {
                throw NoiseError.replayNonce(received: nonce, expectedAfter: receiveNonce)
            }
            let plaintext: Data
            do {
                plaintext = try SymmetricState.aeadDecrypt(
                    key: receiveKey,
                    nonce: nonce,
                    ad: Data(),
                    ciphertext: ciphertext,
                    suite: suite
                )
            } catch {
                throw NoiseError.decryptionFailed
            }
            receiveNonce = nonce
            return plaintext
        }

        public mutating func wipe() {
            SecureBytes.wipe(&sendKey)
            SecureBytes.wipe(&receiveKey)
        }
    }

    // MARK: - Responder (used by BitwardenLiteHost)

    public final class HandshakeResponder {
        private let suite: CipherSuite
        private var symmetric: SymmetricState
        private var remoteEphemeral: Data?
        private var completed = false

        public init(suite: CipherSuite) {
            self.suite = suite
            self.symmetric = SymmetricState(suite: suite)
            // Noise NN has empty prologue and no pre-messages
            self.symmetric.mixHash(Data())
        }

        public func readStartMessage(_ noiseFrame: Data) throws {
            let pubLen = suite.dhPublicKeyLength
            guard noiseFrame.count >= pubLen else {
                throw NoiseError.invalidHandshakeMessage
            }
            let re = Data(noiseFrame.prefix(pubLen))
            let payloadCiphertext = Data(noiseFrame.dropFirst(pubLen))
            symmetric.mixHash(re)
            _ = try symmetric.decryptAndHash(payloadCiphertext)
            remoteEphemeral = re
        }

        public func writeResponseMessage() throws -> (responseFrame: Data, transport: TransportState) {
            guard !completed, let re = remoteEphemeral else {
                throw NoiseError.invalidState
            }
            let eph = EphemeralKeyPair.generate(for: suite)
            let ePub = eph.publicKeyBytes
            symmetric.mixHash(ePub)

            let dhSecret: Data
            do {
                dhSecret = try eph.dh(remotePublicKey: re)
            } catch {
                throw NoiseError.dhFailed
            }
            symmetric.mixKey(dhSecret)

            let encryptedEmptyPayload = try symmetric.encryptAndHash(Data())
            var response = Data(capacity: ePub.count + encryptedEmptyPayload.count)
            response.append(ePub)
            response.append(encryptedEmptyPayload)

            let (i2r, r2i) = symmetric.split()
            completed = true
            // Responder sends with r2i and receives with i2r.
            let transport = TransportState(suite: suite, sendKey: r2i, receiveKey: i2r)
            return (response, transport)
        }
    }

    // MARK: - Initiator (used in XCTest verification)

    public final class HandshakeInitiator {
        private let suite: CipherSuite
        private var symmetric: SymmetricState
        private var ephemeral: EphemeralKeyPair?
        private var completed = false

        public init(suite: CipherSuite) {
            self.suite = suite
            self.symmetric = SymmetricState(suite: suite)
            self.symmetric.mixHash(Data())
        }

        public func writeStartMessage() throws -> Data {
            guard ephemeral == nil else { throw NoiseError.invalidState }
            let eph = EphemeralKeyPair.generate(for: suite)
            ephemeral = eph
            let ePub = eph.publicKeyBytes
            symmetric.mixHash(ePub)
            let encryptedPayload = try symmetric.encryptAndHash(Data())
            var out = Data(capacity: ePub.count + encryptedPayload.count)
            out.append(ePub)
            out.append(encryptedPayload)
            return out
        }

        public func readResponseMessage(_ noiseFrame: Data) throws -> TransportState {
            guard !completed, let eph = ephemeral else { throw NoiseError.invalidState }
            let pubLen = suite.dhPublicKeyLength
            guard noiseFrame.count >= pubLen else {
                throw NoiseError.invalidHandshakeMessage
            }
            let re = Data(noiseFrame.prefix(pubLen))
            let payloadCiphertext = Data(noiseFrame.dropFirst(pubLen))
            symmetric.mixHash(re)

            let dhSecret: Data
            do {
                dhSecret = try eph.dh(remotePublicKey: re)
            } catch {
                throw NoiseError.dhFailed
            }
            symmetric.mixKey(dhSecret)
            _ = try symmetric.decryptAndHash(payloadCiphertext)

            let (i2r, r2i) = symmetric.split()
            completed = true
            // Initiator sends with i2r and receives with r2i.
            return TransportState(suite: suite, sendKey: i2r, receiveKey: r2i)
        }
    }
}
