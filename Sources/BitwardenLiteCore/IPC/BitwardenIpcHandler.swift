import Foundation

/// Implements the 2026 Bitwarden SDK IPC protocol (`bitwarden-ipc` + `bitwarden-shared-unlock` biometrics RPC)
/// over Native Messaging JSON envelopes.
///
/// Transport framing:
/// - Browser -> Desktop:
///   `{ "type": "bitwarden-ipc-message", "message": { "destination": "DesktopRenderer" | "DesktopMain", "payload": [UInt8], "topic": String? } }`
/// - Desktop -> Browser:
///   - When answering `DesktopRenderer`:
///     `{ "type": "forwarded-bitwarden-ipc-message", "message": { "destination": { "BrowserBackground": { "id": "Own" } }, "payload": [UInt8], "topic": String? }, "originalSource": "DesktopRenderer" }`
///   - When answering `DesktopMain`:
///     `{ "type": "bitwarden-ipc-message", "message": { "destination": { "BrowserBackground": { "id": "Own" } }, "payload": [UInt8], "topic": String? } }`
public final class BitwardenIpcHandler {
    private static let desktopVersion = "2026.11.0"
    private static let rpcRequestTopic = "RpcRequestMessage"
    private static let rpcResponsePrefix = "RpcResponseMessage:"
    private static let fragmentTopic = "IpcFragment"
    private static let fragmentPrefix = "IpcFragment/"
    private static let maxReassembledPayloadSize = 5 * 1024 * 1024

    private enum DestinationKind: String {
        case desktopRenderer = "DesktopRenderer"
        case desktopMain = "DesktopMain"
    }

    private struct FragmentAssembly {
        let messageId: UInt64
        let originalTopic: String?
        let totalLength: Int
        var buffer: Data
        var nextIndex: UInt32
    }

    private let accountProvider: () -> [StoredAccount]
    private let keyStore: UserKeyStore
    private let biometrics: BiometricAuthenticating
    private let allowPasswordFallbackProvider: () -> Bool
    private let log: (String) -> Void

    private var sessions: [DestinationKind: NoiseProtocol.TransportState] = [:]
    private var fragmentAssemblies: [DestinationKind: [UInt64: FragmentAssembly]] = [:]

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

    /// Processes a single incoming JSON envelope of type `"bitwarden-ipc-message"` and returns
    /// zero or more outgoing JSON envelopes to send back over stdout.
    public func handleEnvelope(_ envelope: [String: Any]) async -> [[String: Any]] {
        guard let messageDict = envelope["message"] as? [String: Any],
              let destStr = messageDict["destination"] as? String,
              let destination = DestinationKind(rawValue: destStr),
              let payloadNums = messageDict["payload"] as? [Any] else {
            return []
        }

        var payloadBytes = Data()
        payloadBytes.reserveCapacity(payloadNums.count)
        for item in payloadNums {
            guard let num = item as? NSNumber else { return [] }
            let val = num.intValue
            guard (0...255).contains(val) else { return [] }
            payloadBytes.append(UInt8(val))
        }

        let topic = messageDict["topic"] as? String

        let frame: CBORCodec.NoiseFrame
        do {
            frame = try CBORCodec.NoiseFrame.decode(payloadBytes)
        } catch {
            log("Ignoring malformed CBOR frame for \(destStr): \(error)")
            return []
        }

        switch frame {
        case .handshakeStart(let suiteName, let noiseFrame):
            guard let suite = NoiseProtocol.CipherSuite(rawValue: suiteName) else {
                log("Unsupported Noise ciphersuite: \(suiteName)")
                return []
            }
            do {
                let responder = NoiseProtocol.HandshakeResponder(suite: suite)
                try responder.readStartMessage(noiseFrame)
                let (responseFrame, transport) = try responder.writeResponseMessage()
                sessions[destination]?.wipe()
                sessions[destination] = transport
                fragmentAssemblies[destination] = nil
                log("Noise handshake completed for \(destStr) with \(suiteName)")

                let replyBytes = CBORCodec.NoiseFrame.handshakeFinish(noiseFrame: responseFrame).encode()
                return [wrapOutgoing(payload: replyBytes, topic: nil, from: destination)]
            } catch {
                log("Noise handshake failed for \(destStr): \(error)")
                return []
            }

        case .handshakeFinish:
            return []

        case .cryptoInvalidated:
            log("Received CryptoInvalidated for \(destStr), clearing Noise session")
            sessions[destination]?.wipe()
            sessions[destination] = nil
            fragmentAssemblies[destination] = nil
            return []

        case .transportFrame(let ciphertext, let nonce):
            guard var session = sessions[destination] else {
                log("No Noise session for \(destStr), replying with CryptoInvalidated")
                let invalidated = CBORCodec.NoiseFrame.cryptoInvalidated.encode()
                return [wrapOutgoing(payload: invalidated, topic: nil, from: destination)]
            }

            let plaintext: Data
            do {
                plaintext = try session.decrypt(ciphertext: ciphertext, nonce: nonce)
                sessions[destination] = session
            } catch {
                log("Failed to decrypt Noise frame for \(destStr): \(error)")
                return []
            }

            guard let (reassembledPayload, effectiveTopic) = handleFragmentIfNeeded(
                payload: plaintext,
                topic: topic,
                destination: destination
            ) else {
                // Fragment buffered waiting for remaining chunks, or invalid fragment discarded.
                return []
            }

            guard effectiveTopic == Self.rpcRequestTopic else {
                // Non-RPC messages (e.g. `password-manager.shared-unlock.sync`) are acknowledged silently.
                return []
            }

            guard let replyPlaintext = await handleRpcRequest(reassembledPayload) else {
                return []
            }

            guard var activeSession = sessions[destination] else {
                return []
            }

            // Extract response topic from request JSON (`response_topic` or `RpcResponseMessage:<request_id>`)
            let responseTopic: String? = (try? JSONSerialization.jsonObject(with: reassembledPayload) as? [String: Any])
                .flatMap { json in
                    if let rt = json["response_topic"] as? String { return rt }
                    if let rid = json["request_id"] as? String { return Self.rpcResponsePrefix + rid }
                    return nil
                }

            do {
                let (ct, outNonce) = try activeSession.encrypt(replyPlaintext)
                sessions[destination] = activeSession
                let frameBytes = CBORCodec.NoiseFrame.transportFrame(payload: ct, nonce: outNonce).encode()
                return [wrapOutgoing(payload: frameBytes, topic: responseTopic, from: destination)]
            } catch {
                log("Failed to encrypt RPC response for \(destStr): \(error)")
                return []
            }
        }
    }

    // MARK: - Fragmentation Reassembly

    private func handleFragmentIfNeeded(
        payload: Data,
        topic: String?,
        destination: DestinationKind
    ) -> (Data, String?)? {
        let originalTopic: String?
        if topic == Self.fragmentTopic {
            originalTopic = nil
        } else if let topic, topic.hasPrefix(Self.fragmentPrefix) {
            originalTopic = String(topic.dropFirst(Self.fragmentPrefix.count))
        } else {
            return (payload, topic)
        }

        guard let (headerVal, chunkData) = try? CBORCodec.decodePrefix(payload),
              let messageId = headerVal["message_id"]?.uintValue,
              let index64 = headerVal["index"]?.uintValue,
              let totalLen64 = headerVal["total_len"]?.uintValue,
              totalLen64 <= UInt64(Self.maxReassembledPayloadSize) else {
            return nil
        }

        let index = UInt32(truncatingIfNeeded: index64)
        let totalLength = Int(totalLen64)
        var map = fragmentAssemblies[destination] ?? [:]

        if index == 0 {
            if chunkData.count == totalLength {
                return (chunkData, originalTopic)
            }
            guard chunkData.count < totalLength else { return nil }
            var buf = Data(capacity: totalLength)
            buf.append(chunkData)
            map[messageId] = FragmentAssembly(
                messageId: messageId,
                originalTopic: originalTopic,
                totalLength: totalLength,
                buffer: buf,
                nextIndex: 1
            )
            fragmentAssemblies[destination] = map
            return nil
        }

        guard var assembly = map[messageId],
              assembly.nextIndex == index,
              assembly.buffer.count + chunkData.count <= assembly.totalLength else {
            map.removeValue(forKey: messageId)
            fragmentAssemblies[destination] = map
            return nil
        }

        assembly.buffer.append(chunkData)
        assembly.nextIndex &+= 1

        if assembly.buffer.count == assembly.totalLength {
            map.removeValue(forKey: messageId)
            fragmentAssemblies[destination] = map
            return (assembly.buffer, assembly.originalTopic)
        }

        map[messageId] = assembly
        fragmentAssemblies[destination] = map
        return nil
    }

    // MARK: - JSON-RPC Dispatch

    private func handleRpcRequest(_ payload: Data) async -> Data? {
        guard let reqJson = try? JSONSerialization.jsonObject(with: payload) as? [String: Any],
              let requestId = reqJson["request_id"] as? String,
              let requestType = reqJson["request_type"] as? String else {
            return nil
        }

        let requestBody = reqJson["request"]
        let resultObject: [String: Any]

        switch requestType {
        case "DiscoverRequest":
            resultObject = [
                "Ok": [
                    "version": Self.desktopVersion,
                ],
            ]

        case "GetBiometricsStatus":
            let userId = (requestBody as? [String: Any])?["user_id"] as? String
            let status = resolveBiometricsStatus(userId: userId)
            resultObject = ["Ok": status]

        case "UnlockBiometrics":
            let userId = (requestBody as? [String: Any])?["user_id"] as? String
            let userKeyB64 = await performBiometricUnlock(userId: userId)
            if let userKeyB64 {
                resultObject = ["Ok": ["user_key": userKeyB64]]
            } else {
                resultObject = ["Ok": ["user_key": NSNull()]]
            }

        case "AuthenticateBiometrics":
            let ok = await biometrics.authenticate(
                reason: "Verify your identity for Bitwarden browser extension.",
                allowPasswordFallback: allowPasswordFallbackProvider()
            )
            resultObject = ["Ok": ok]

        default:
            log("Unhandled RPC request_type: \(requestType)")
            resultObject = ["Err": "NoHandlerFound"]
        }

        let responseDict: [String: Any] = [
            "result": resultObject,
            "request_id": requestId,
            "request_type": requestType,
        ]
        return try? JSONSerialization.data(withJSONObject: responseDict)
    }

    private func resolveBiometricsStatus(userId: String?) -> String {
        let allowFallback = allowPasswordFallbackProvider()
        if biometrics.hardwareStatus(allowPasswordFallback: allowFallback) == .unavailable {
            return "HardwareUnavailable"
        }
        guard let userId = userId?.lowercased(), !userId.isEmpty else {
            return "NotEnabled"
        }
        let accounts = accountProvider()
        guard let account = accounts.first(where: { $0.userId.lowercased() == userId }),
              account.biometricEnabled,
              keyStore.hasUserKey(forUserId: userId) else {
            return "NotEnabled"
        }
        return "Available"
    }

    private func performBiometricUnlock(userId: String?) async -> String? {
        guard let userId = userId?.lowercased(), !userId.isEmpty else {
            return nil
        }
        let accounts = accountProvider()
        guard let account = accounts.first(where: { $0.userId.lowercased() == userId }),
              account.biometricEnabled,
              keyStore.hasUserKey(forUserId: userId) else {
            log("Biometric unlock requested for unconfigured user \(userId)")
            return nil
        }

        let reason = "Unlock Bitwarden vault (\(account.email))"
        let authed = await biometrics.authenticate(
            reason: reason,
            allowPasswordFallback: allowPasswordFallbackProvider()
        )
        guard authed else {
            log("Touch ID canceled/failed for \(account.email)")
            return nil
        }

        guard var keyData = try? keyStore.loadUserKey(forUserId: userId) else {
            log("Failed to load Keychain user key for \(userId)")
            return nil
        }
        defer { SecureBytes.wipe(&keyData) }
        return keyData.base64EncodedString()
    }

    // MARK: - Envelope Wrapping

    private func wrapOutgoing(payload: Data, topic: String?, from source: DestinationKind) -> [String: Any] {
        let topicValue: Any = topic ?? NSNull()
        let innerMessage: [String: Any] = [
            "destination": [
                "BrowserBackground": [
                    "id": "Own",
                ],
            ],
            "payload": payload.map { Int($0) },
            "topic": topicValue,
        ]

        switch source {
        case .desktopRenderer:
            return [
                "type": "forwarded-bitwarden-ipc-message",
                "message": innerMessage,
                "originalSource": "DesktopRenderer",
            ]
        case .desktopMain:
            return [
                "type": "bitwarden-ipc-message",
                "message": innerMessage,
            ]
        }
    }
}
