import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Chrome/Firefox Native Messaging 4-byte native-endian length-prefixed JSON framing + message router.
public enum NativeMessagingFraming {
    public static let maxMessageSize = 1024 * 1024

    public enum FramingError: Error, Equatable {
        case invalidLength(UInt32)
        case readFailed(Int32)
        case writeFailed(Int32)
    }

    public static func encodeFrame(_ jsonObject: [String: Any]) throws -> Data {
        let body = try JSONSerialization.data(withJSONObject: jsonObject)
        var length = UInt32(body.count).littleEndian
        var frame = Data(capacity: 4 + body.count)
        withUnsafeBytes(of: &length) { frame.append(contentsOf: $0) }
        frame.append(body)
        return frame
    }

    /// Reads one Native Messaging frame from `fd`. Returns `nil` cleanly on EOF.
    public static func readFrame(from fd: Int32) throws -> Data? {
        guard let header = try readExact(4, from: fd) else {
            return nil
        }
        let rawLen = header.withUnsafeBytes { ptr in
            UInt32(littleEndian: ptr.load(as: UInt32.self))
        }
        guard rawLen > 0, Int(rawLen) <= maxMessageSize else {
            throw FramingError.invalidLength(rawLen)
        }
        guard let body = try readExact(Int(rawLen), from: fd) else {
            return nil
        }
        return body
    }

    public static func writeFrame(_ jsonObject: [String: Any], to fd: Int32) throws {
        let frame = try encodeFrame(jsonObject)
        try writeExact(frame, to: fd)
    }

    private static func readExact(_ count: Int, from fd: Int32) throws -> Data? {
        var buffer = Data(count: count)
        var totalRead = 0
        while totalRead < count {
            let bytesRead = buffer.withUnsafeMutableBytes { rawPtr -> Int in
                let ptr = rawPtr.baseAddress!.advanced(by: totalRead)
                #if canImport(Darwin)
                return Darwin.read(fd, ptr, count - totalRead)
                #else
                return Glibc.read(fd, ptr, count - totalRead)
                #endif
            }
            if bytesRead == 0 {
                return totalRead == 0 ? nil : nil
            }
            if bytesRead < 0 {
                let err = errno
                if err == EINTR { continue }
                throw FramingError.readFailed(err)
            }
            totalRead += bytesRead
        }
        return buffer
    }

    private static func writeExact(_ data: Data, to fd: Int32) throws {
        var totalWritten = 0
        let count = data.count
        while totalWritten < count {
            let written = data.withUnsafeBytes { rawPtr -> Int in
                let ptr = rawPtr.baseAddress!.advanced(by: totalWritten)
                #if canImport(Darwin)
                return Darwin.write(fd, ptr, count - totalWritten)
                #else
                return Glibc.write(fd, ptr, count - totalWritten)
                #endif
            }
            if written < 0 {
                let err = errno
                if err == EINTR { continue }
                throw FramingError.writeFailed(err)
            }
            totalWritten += written
        }
    }
}

/// Top-level Native Messaging router connecting `stdin`/`stdout` to both the 2026 SDK IPC handler
/// and the legacy Native Messaging handler.
public final class NativeMessagingRouter {
    private let ipcHandler: BitwardenIpcHandler
    private let legacyHandler: LegacyNativeMessagingHandler
    private let log: (String) -> Void

    public init(
        accountProvider: @escaping () -> [StoredAccount],
        keyStore: UserKeyStore,
        biometrics: BiometricAuthenticating,
        allowPasswordFallbackProvider: @escaping () -> Bool = { false },
        log: @escaping (String) -> Void = { _ in }
    ) {
        self.ipcHandler = BitwardenIpcHandler(
            accountProvider: accountProvider,
            keyStore: keyStore,
            biometrics: biometrics,
            allowPasswordFallbackProvider: allowPasswordFallbackProvider,
            log: log
        )
        self.legacyHandler = LegacyNativeMessagingHandler(
            accountProvider: accountProvider,
            keyStore: keyStore,
            biometrics: biometrics,
            allowPasswordFallbackProvider: allowPasswordFallbackProvider,
            log: log
        )
        self.log = log
    }

    /// Processes one raw UTF-8 JSON message payload and returns outgoing JSON objects.
    public func handleRawMessage(_ data: Data) async -> [[String: Any]] {
        guard let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            log("Ignoring non-object JSON message")
            return []
        }

        if let type = json["type"] as? String, type == "bitwarden-ipc-message" {
            return await ipcHandler.handleEnvelope(json)
        }

        if json["appId"] != nil {
            return await legacyHandler.handleEnvelope(json)
        }

        log("Ignoring unrecognized Native Messaging payload keys: \(Array(json.keys))")
        return []
    }

    /// Runs the blocking `stdin`/`stdout` Native Messaging loop until EOF or error.
    public func runStdioLoop(inputFd: Int32 = STDIN_FILENO, outputFd: Int32 = STDOUT_FILENO) async {
        // Emit the exact proxy connection announcement expected by DesktopIpcTransport.
        do {
            try NativeMessagingFraming.writeFrame(["command": "connected"], to: outputFd)
            log("Sent {\"command\":\"connected\"}")
        } catch {
            log("Failed to write connected announcement: \(error)")
            return
        }

        while true {
            let incoming: Data?
            do {
                incoming = try NativeMessagingFraming.readFrame(from: inputFd)
            } catch {
                log("Error reading stdin frame: \(error)")
                break
            }

            guard let incoming else {
                log("Received EOF from browser, exiting cleanly")
                break
            }

            let responses = await handleRawMessage(incoming)
            for response in responses {
                do {
                    try NativeMessagingFraming.writeFrame(response, to: outputFd)
                } catch {
                    log("Error writing stdout frame: \(error)")
                    return
                }
            }
        }
    }
}
