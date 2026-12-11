import Foundation

/// Minimal, strict RFC 8949 CBOR codec matching `ciborium` wire encoding used by `bitwarden-ipc`.
public enum CBORCodec {
    public enum CBORError: Error, Equatable {
        case unexpectedEOF
        case unsupportedMajorType(UInt8)
        case unsupportedAdditionalInfo(UInt8)
        case invalidUTF8
        case invalidMapKey
        case trailingBytes
        case invalidFrame(String)
    }

    public indirect enum Value: Equatable {
        case unsigned(UInt64)
        case negative(Int64)
        case bytes(Data)
        case text(String)
        case array([Value])
        case map([(Value, Value)])
        case bool(Bool)
        case null

        public static func == (lhs: Value, rhs: Value) -> Bool {
            switch (lhs, rhs) {
            case (.unsigned(let a), .unsigned(let b)): return a == b
            case (.negative(let a), .negative(let b)): return a == b
            case (.bytes(let a), .bytes(let b)): return a == b
            case (.text(let a), .text(let b)): return a == b
            case (.array(let a), .array(let b)): return a == b
            case (.map(let a), .map(let b)):
                guard a.count == b.count else { return false }
                return zip(a, b).allSatisfy { $0.0 == $1.0 && $0.1 == $1.1 }
            case (.bool(let a), .bool(let b)): return a == b
            case (.null, .null): return true
            default: return false
            }
        }

        public var textValue: String? {
            if case .text(let s) = self { return s }
            return nil
        }

        public var uintValue: UInt64? {
            if case .unsigned(let u) = self { return u }
            return nil
        }

        /// Extracts raw bytes from either CBOR byte string (`bstr`) or CBOR array of uint8 (`Vec<u8>` in Rust ciborium).
        public var byteDataValue: Data? {
            switch self {
            case .bytes(let data):
                return data
            case .array(let items):
                var out = Data(capacity: items.count)
                for item in items {
                    guard case .unsigned(let v) = item, v <= 255 else { return nil }
                    out.append(UInt8(v))
                }
                return out
            default:
                return nil
            }
        }

        public subscript(key: String) -> Value? {
            guard case .map(let pairs) = self else { return nil }
            for (k, v) in pairs {
                if k == .text(key) { return v }
            }
            return nil
        }
    }

    // MARK: - Decode

    public static func decode(_ data: Data) throws -> Value {
        let bytes = data.startIndex == 0 ? data : Data(data)
        var offset = 0
        let value = try decodeNext(from: bytes, offset: &offset)
        guard offset == bytes.count else {
            throw CBORError.trailingBytes
        }
        return value
    }

    /// Decodes a single CBOR item from the start of `data` and returns `(value, remainingBytes)`.
    /// Used by `FragmentFrame` (`FragmentHeader` CBOR followed immediately by raw fragment bytes).
    public static func decodePrefix(_ data: Data) throws -> (Value, Data) {
        let bytes = data.startIndex == 0 ? data : Data(data)
        var offset = 0
        let value = try decodeNext(from: bytes, offset: &offset)
        return (value, Data(bytes.dropFirst(offset)))
    }

    private static func decodeNext(from data: Data, offset: inout Int) throws -> Value {
        guard offset < data.count else { throw CBORError.unexpectedEOF }
        let initial = data[offset]
        offset += 1

        let major = initial >> 5
        let ai = initial & 0x1F

        switch major {
        case 0: // Unsigned integer
            let arg = try readArgument(ai: ai, data: data, offset: &offset)
            return .unsigned(arg)

        case 1: // Negative integer (-1 - arg)
            let arg = try readArgument(ai: ai, data: data, offset: &offset)
            guard arg <= UInt64(Int64.max) else {
                throw CBORError.unsupportedAdditionalInfo(ai)
            }
            return .negative(-1 - Int64(arg))

        case 2: // Byte string
            if ai == 31 {
                var combined = Data()
                while true {
                    guard offset < data.count else { throw CBORError.unexpectedEOF }
                    if data[offset] == 0xFF { offset += 1; break }
                    let chunk = try decodeNext(from: data, offset: &offset)
                    guard case .bytes(let b) = chunk else { throw CBORError.invalidFrame("Expected bstr chunk") }
                    combined.append(b)
                }
                return .bytes(combined)
            }
            let len = Int(try readArgument(ai: ai, data: data, offset: &offset))
            guard offset + len <= data.count else { throw CBORError.unexpectedEOF }
            let slice = Data(data[offset..<(offset + len)])
            offset += len
            return .bytes(slice)

        case 3: // Text string
            if ai == 31 {
                var combined = ""
                while true {
                    guard offset < data.count else { throw CBORError.unexpectedEOF }
                    if data[offset] == 0xFF { offset += 1; break }
                    let chunk = try decodeNext(from: data, offset: &offset)
                    guard case .text(let s) = chunk else { throw CBORError.invalidFrame("Expected tstr chunk") }
                    combined.append(s)
                }
                return .text(combined)
            }
            let len = Int(try readArgument(ai: ai, data: data, offset: &offset))
            guard offset + len <= data.count else { throw CBORError.unexpectedEOF }
            let slice = data[offset..<(offset + len)]
            offset += len
            guard let str = String(data: slice, encoding: .utf8) else {
                throw CBORError.invalidUTF8
            }
            return .text(str)

        case 4: // Array
            if ai == 31 {
                var items: [Value] = []
                while true {
                    guard offset < data.count else { throw CBORError.unexpectedEOF }
                    if data[offset] == 0xFF { offset += 1; break }
                    items.append(try decodeNext(from: data, offset: &offset))
                }
                return .array(items)
            }
            let count = Int(try readArgument(ai: ai, data: data, offset: &offset))
            var items: [Value] = []
            items.reserveCapacity(min(count, 4096))
            for _ in 0..<count {
                items.append(try decodeNext(from: data, offset: &offset))
            }
            return .array(items)

        case 5: // Map
            if ai == 31 {
                var pairs: [(Value, Value)] = []
                while true {
                    guard offset < data.count else { throw CBORError.unexpectedEOF }
                    if data[offset] == 0xFF { offset += 1; break }
                    let k = try decodeNext(from: data, offset: &offset)
                    let v = try decodeNext(from: data, offset: &offset)
                    pairs.append((k, v))
                }
                return .map(pairs)
            }
            let count = Int(try readArgument(ai: ai, data: data, offset: &offset))
            var pairs: [(Value, Value)] = []
            pairs.reserveCapacity(min(count, 1024))
            for _ in 0..<count {
                let k = try decodeNext(from: data, offset: &offset)
                let v = try decodeNext(from: data, offset: &offset)
                pairs.append((k, v))
            }
            return .map(pairs)

        case 6: // Semantic tag (unwrap tag and return tagged value)
            _ = try readArgument(ai: ai, data: data, offset: &offset)
            return try decodeNext(from: data, offset: &offset)

        case 7: // Simple values
            switch ai {
            case 20: return .bool(false)
            case 21: return .bool(true)
            case 22, 23: return .null
            default:
                throw CBORError.unsupportedAdditionalInfo(ai)
            }

        default:
            throw CBORError.unsupportedMajorType(major)
        }
    }

    private static func readArgument(ai: UInt8, data: Data, offset: inout Int) throws -> UInt64 {
        if ai < 24 {
            return UInt64(ai)
        }
        let byteCount: Int
        switch ai {
        case 24: byteCount = 1
        case 25: byteCount = 2
        case 26: byteCount = 4
        case 27: byteCount = 8
        default: throw CBORError.unsupportedAdditionalInfo(ai)
        }
        guard offset + byteCount <= data.count else { throw CBORError.unexpectedEOF }
        var result: UInt64 = 0
        for _ in 0..<byteCount {
            result = (result << 8) | UInt64(data[offset])
            offset += 1
        }
        return result
    }

    // MARK: - Encode

    public static func encode(_ value: Value) -> Data {
        var out = Data()
        append(value, to: &out)
        return out
    }

    private static func append(_ value: Value, to out: inout Data) {
        switch value {
        case .unsigned(let u):
            appendHeader(major: 0, argument: u, to: &out)

        case .negative(let n):
            let encoded = UInt64(bitPattern: -1 &- n)
            appendHeader(major: 1, argument: encoded, to: &out)

        case .bytes(let data):
            appendHeader(major: 2, argument: UInt64(data.count), to: &out)
            out.append(data)

        case .text(let str):
            let utf8 = Data(str.utf8)
            appendHeader(major: 3, argument: UInt64(utf8.count), to: &out)
            out.append(utf8)

        case .array(let items):
            appendHeader(major: 4, argument: UInt64(items.count), to: &out)
            for item in items {
                append(item, to: &out)
            }

        case .map(let pairs):
            appendHeader(major: 5, argument: UInt64(pairs.count), to: &out)
            for (k, v) in pairs {
                append(k, to: &out)
                append(v, to: &out)
            }

        case .bool(let b):
            out.append(b ? 0xF5 : 0xF4)

        case .null:
            out.append(0xF6)
        }
    }

    private static func appendHeader(major: UInt8, argument: UInt64, to out: inout Data) {
        let prefix = major << 5
        if argument < 24 {
            out.append(prefix | UInt8(argument))
        } else if argument <= UInt64(UInt8.max) {
            out.append(prefix | 24)
            out.append(UInt8(argument))
        } else if argument <= UInt64(UInt16.max) {
            out.append(prefix | 25)
            out.append(UInt8((argument >> 8) & 0xFF))
            out.append(UInt8(argument & 0xFF))
        } else if argument <= UInt64(UInt32.max) {
            out.append(prefix | 26)
            out.append(UInt8((argument >> 24) & 0xFF))
            out.append(UInt8((argument >> 16) & 0xFF))
            out.append(UInt8((argument >> 8) & 0xFF))
            out.append(UInt8(argument & 0xFF))
        } else {
            out.append(prefix | 27)
            for shift in stride(from: 56, through: 0, by: -8) {
                out.append(UInt8((argument >> shift) & 0xFF))
            }
        }
    }

    // MARK: - bitwarden-ipc Wire Frames

    public enum NoiseFrame: Equatable {
        case handshakeStart(ciphersuite: String, noiseFrame: Data)
        case handshakeFinish(noiseFrame: Data)
        case transportFrame(payload: Data, nonce: UInt64)
        case cryptoInvalidated

        public func encode() -> Data {
            switch self {
            case .handshakeStart(let suite, let frame):
                // `HandshakeStartMessage { ciphersuite, noise_frame: Vec<u8> }`
                return CBORCodec.encode(.map([
                    (.text("HandshakeStart"), .map([
                        (.text("ciphersuite"), .text(suite)),
                        (.text("noise_frame"), .array(frame.map { .unsigned(UInt64($0)) })),
                    ])),
                ]))

            case .handshakeFinish(let frame):
                // `#[serde(transparent)] struct HandshakeFinishMessage { noise_frame: Vec<u8> }`
                return CBORCodec.encode(.map([
                    (.text("HandshakeFinish"), .array(frame.map { .unsigned(UInt64($0)) })),
                ]))

            case .transportFrame(let payload, let nonce):
                // `TransportFrame { payload: ByteBuf, nonce: u64 }` -> payload is CBOR major type 2 (bstr)!
                return CBORCodec.encode(.map([
                    (.text("TransportFrame"), .map([
                        (.text("payload"), .bytes(payload)),
                        (.text("nonce"), .unsigned(nonce)),
                    ])),
                ]))

            case .cryptoInvalidated:
                return CBORCodec.encode(.text("CryptoInvalidated"))
            }
        }

        public static func decode(_ data: Data) throws -> NoiseFrame {
            let value = try CBORCodec.decode(data)
            if case .text("CryptoInvalidated") = value {
                return .cryptoInvalidated
            }
            if let hs = value["HandshakeStart"],
               let suite = hs["ciphersuite"]?.textValue,
               let frameBytes = hs["noise_frame"]?.byteDataValue {
                return .handshakeStart(ciphersuite: suite, noiseFrame: frameBytes)
            }
            if let hf = value["HandshakeFinish"],
               let frameBytes = hf.byteDataValue {
                return .handshakeFinish(noiseFrame: frameBytes)
            }
            if let tf = value["TransportFrame"],
               let payload = tf["payload"]?.byteDataValue,
               let nonce = tf["nonce"]?.uintValue {
                return .transportFrame(payload: payload, nonce: nonce)
            }
            throw CBORError.invalidFrame("Unknown bitwarden-ipc CBOR frame")
        }
    }
}
