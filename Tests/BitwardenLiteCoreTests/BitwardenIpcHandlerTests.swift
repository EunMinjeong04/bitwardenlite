@testable import BitwardenLiteCore
import Security
import XCTest

private final class MockUserKeyStore: UserKeyStore, @unchecked Sendable {
    var keys: [String: Data] = [:]

    func saveUserKey(_ userKey: Data, forUserId userId: String) throws {
        keys[userId.lowercased()] = userKey
    }

    func loadUserKey(forUserId userId: String) throws -> Data? {
        keys[userId.lowercased()]
    }

    func hasUserKey(forUserId userId: String) -> Bool {
        keys[userId.lowercased()] != nil
    }

    func deleteUserKey(forUserId userId: String) throws {
        keys.removeValue(forKey: userId.lowercased())
    }
}

private final class MockBiometrics: BiometricAuthenticating, @unchecked Sendable {
    var status: BiometricHardwareStatus = .available
    var shouldAuthenticate = true
    var authenticateCalls = 0

    func hardwareStatus(allowPasswordFallback: Bool) -> BiometricHardwareStatus {
        status
    }

    func authenticate(reason: String, allowPasswordFallback: Bool) async -> Bool {
        authenticateCalls += 1
        return shouldAuthenticate
    }
}

final class BitwardenIpcHandlerTests: XCTestCase {
    private func makeBrowserEnvelope(destination: String, payload: Data, topic: String?) -> [String: Any] {
        [
            "type": "bitwarden-ipc-message",
            "message": [
                "destination": destination,
                "payload": payload.map { Int($0) },
                "topic": topic as Any,
            ],
        ]
    }

    private func decodeBrowserReply(
        _ reply: [String: Any],
        transport: inout NoiseProtocol.TransportState
    ) throws -> (topic: String?, json: [String: Any]) {
        XCTAssertEqual(reply["type"] as? String, "forwarded-bitwarden-ipc-message")
        XCTAssertEqual(reply["originalSource"] as? String, "DesktopRenderer")
        let msg = try XCTUnwrap(reply["message"] as? [String: Any])
        let nums = try XCTUnwrap(msg["payload"] as? [Int])
        let cbor = Data(nums.map { UInt8($0) })
        let frame = try CBORCodec.NoiseFrame.decode(cbor)
        guard case .transportFrame(let ct, let nonce) = frame else {
            XCTFail("Expected TransportFrame")
            throw CBORCodec.CBORError.invalidFrame("Expected TransportFrame")
        }
        let plain = try transport.decrypt(ciphertext: ct, nonce: nonce)
        let json = try XCTUnwrap(try JSONSerialization.jsonObject(with: plain) as? [String: Any])
        return (msg["topic"] as? String, json)
    }

    func testFullSdkIpcBiometricUnlockFlow() async throws {
        let userId = "11111111-2222-3333-4444-555555555555"
        let userKey = Data(repeating: 0x42, count: 64)
        let account = StoredAccount(userId: userId, email: "user@example.com", server: .us)

        let keyStore = MockUserKeyStore()
        try keyStore.saveUserKey(userKey, forUserId: userId)
        let bio = MockBiometrics()

        let router = NativeMessagingRouter(
            accountProvider: { [account] },
            keyStore: keyStore,
            biometrics: bio
        )

        // 1. Handshake
        let initiator = NoiseProtocol.HandshakeInitiator(suite: .p256AesGcmSha256)
        let startNoise = try initiator.writeStartMessage()
        let startCbor = CBORCodec.NoiseFrame.handshakeStart(
            ciphersuite: NoiseProtocol.CipherSuite.p256AesGcmSha256.rawValue,
            noiseFrame: startNoise
        ).encode()
        let handshakeReplies = await router.handleRawMessage(
            try JSONSerialization.data(withJSONObject: makeBrowserEnvelope(destination: "DesktopRenderer", payload: startCbor, topic: nil))
        )
        XCTAssertEqual(handshakeReplies.count, 1)
        let hsMsg = try XCTUnwrap(handshakeReplies[0]["message"] as? [String: Any])
        let hsBytes = Data((try XCTUnwrap(hsMsg["payload"] as? [Int])).map { UInt8($0) })
        guard case .handshakeFinish(let finishNoise) = try CBORCodec.NoiseFrame.decode(hsBytes) else {
            return XCTFail("Expected HandshakeFinish")
        }
        var transport = try initiator.readResponseMessage(finishNoise)

        // Helper to send encrypted RPC
        func sendRpc(id: String, type: String, request: Any) async throws -> [String: Any] {
            let rpcDict: [String: Any] = [
                "request": request,
                "request_id": id,
                "request_type": type,
                "response_topic": "RpcResponseMessage:\(id)",
            ]
            let rpcData = try JSONSerialization.data(withJSONObject: rpcDict)
            let (ct, nonce) = try transport.encrypt(rpcData)
            let tfBytes = CBORCodec.NoiseFrame.transportFrame(payload: ct, nonce: nonce).encode()
            let env = makeBrowserEnvelope(destination: "DesktopRenderer", payload: tfBytes, topic: "RpcRequestMessage")
            let replies = await router.handleRawMessage(try JSONSerialization.data(withJSONObject: env))
            XCTAssertEqual(replies.count, 1)
            let (replyTopic, replyJson) = try decodeBrowserReply(replies[0], transport: &transport)
            XCTAssertEqual(replyTopic, "RpcResponseMessage:\(id)")
            return replyJson
        }

        // 2. DiscoverRequest
        let discoverReply = try await sendRpc(id: "req-1", type: "DiscoverRequest", request: NSNull())
        let discoverOk = try XCTUnwrap((discoverReply["result"] as? [String: Any])?["Ok"] as? [String: Any])
        XCTAssertEqual(discoverOk["version"] as? String, "2026.11.0")

        // 3. GetBiometricsStatus
        let statusReply = try await sendRpc(id: "req-2", type: "GetBiometricsStatus", request: ["user_id": userId])
        XCTAssertEqual((statusReply["result"] as? [String: Any])?["Ok"] as? String, "Available")

        // 4. UnlockBiometrics (approved)
        let unlockReply = try await sendRpc(id: "req-3", type: "UnlockBiometrics", request: ["user_id": userId])
        let unlockOk = try XCTUnwrap((unlockReply["result"] as? [String: Any])?["Ok"] as? [String: Any])
        XCTAssertEqual(unlockOk["user_key"] as? String, userKey.base64EncodedString())
        XCTAssertEqual(bio.authenticateCalls, 1)

        // 5. UnlockBiometrics (canceled)
        bio.shouldAuthenticate = false
        let deniedReply = try await sendRpc(id: "req-4", type: "UnlockBiometrics", request: ["user_id": userId])
        let deniedOk = try XCTUnwrap((deniedReply["result"] as? [String: Any])?["Ok"] as? [String: Any])
        XCTAssertTrue(deniedOk["user_key"] is NSNull)
    }

    func testMissingSessionReturnsCryptoInvalidated() async throws {
        let router = NativeMessagingRouter(
            accountProvider: { [] },
            keyStore: MockUserKeyStore(),
            biometrics: MockBiometrics()
        )
        let fakeTf = CBORCodec.NoiseFrame.transportFrame(payload: Data([1, 2, 3, 4]), nonce: 1).encode()
        let env = makeBrowserEnvelope(destination: "DesktopRenderer", payload: fakeTf, topic: "RpcRequestMessage")
        let replies = await router.handleRawMessage(try JSONSerialization.data(withJSONObject: env))
        XCTAssertEqual(replies.count, 1)
        let msg = try XCTUnwrap(replies[0]["message"] as? [String: Any])
        let bytes = Data((try XCTUnwrap(msg["payload"] as? [Int])).map { UInt8($0) })
        XCTAssertEqual(try CBORCodec.NoiseFrame.decode(bytes), .cryptoInvalidated)
    }

    func testLegacySetupEncryptionAndBiometricUnlock() async throws {
        let userId = "11111111-2222-3333-4444-555555555555"
        let userKey = Data(repeating: 0x55, count: 64)
        let account = StoredAccount(userId: userId, email: "legacy@example.com", server: .us)
        let keyStore = MockUserKeyStore()
        try keyStore.saveUserKey(userKey, forUserId: userId)
        let bio = MockBiometrics()

        let router = NativeMessagingRouter(
            accountProvider: { [account] },
            keyStore: keyStore,
            biometrics: bio
        )

        // Generate an ephemeral 2048-bit RSA keypair and export SPKI-like / PKCS#1 public key
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048,
        ]
        var err: Unmanaged<CFError>?
        let privKey = try XCTUnwrap(SecKeyCreateRandomKey(attrs as CFDictionary, &err))
        let pubKey = try XCTUnwrap(SecKeyCopyPublicKey(privKey))
        let pubData = try XCTUnwrap(SecKeyCopyExternalRepresentation(pubKey, &err) as Data?)

        let setupMsg: [String: Any] = [
            "appId": "app-1",
            "message": [
                "command": "setupEncryption",
                "publicKey": pubData.base64EncodedString(),
            ],
        ]
        let setupReplies = await router.handleRawMessage(try JSONSerialization.data(withJSONObject: setupMsg))
        XCTAssertEqual(setupReplies.count, 1)
        let encSecretB64 = try XCTUnwrap(setupReplies[0]["sharedSecret"] as? String)
        let encSecret = try XCTUnwrap(Data(base64Encoded: encSecretB64))
        let sharedSecret = try XCTUnwrap(SecKeyCreateDecryptedData(privKey, .rsaEncryptionOAEPSHA1, encSecret as CFData, &err) as Data?)
        XCTAssertEqual(sharedSecret.count, 64)

        let reqPayload = try JSONSerialization.data(withJSONObject: [
            "command": "biometricUnlockForUser",
            "userId": userId,
            "messageId": "m1",
        ])
        let encReq = try BitwardenCrypto.encryptAes256CbcHmac(plaintext: reqPayload, key64: sharedSecret)
        let unlockMsg: [String: Any] = [
            "appId": "app-1",
            "message": [
                "encryptedString": encReq.serialized,
            ],
        ]
        let unlockReplies = await router.handleRawMessage(try JSONSerialization.data(withJSONObject: unlockMsg))
        XCTAssertEqual(unlockReplies.count, 1)
        let replyMsg = try XCTUnwrap(unlockReplies[0]["message"] as? [String: Any])
        let replyEncStr = try XCTUnwrap(replyMsg["encryptedString"] as? String)
        let plainReply = try BitwardenCrypto.decryptAes256CbcHmac(encStringString: replyEncStr, key64: sharedSecret)
        let replyJson = try XCTUnwrap(try JSONSerialization.jsonObject(with: plainReply) as? [String: Any])
        XCTAssertEqual(replyJson["response"] as? String, "unlocked")
        XCTAssertEqual(replyJson["userKeyB64"] as? String, userKey.base64EncodedString())
    }
}
