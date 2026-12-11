import Foundation

/// Pure-Swift RFC 7693 BLAKE2b and BLAKE2s implementations.
///
/// - BLAKE2b (with variable output length 1...64 bytes) is required by Argon2id (`H0` and `H'`).
/// - BLAKE2s (32-byte digest and HMAC-BLAKE2s) is required by Noise_NN_25519_ChaChaPoly_BLAKE2s.
public enum Blake2 {
    // MARK: - BLAKE2b

    private static let blake2bIV: [UInt64] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ]

    private static let sigma: [[Int]] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    ]

    @inline(__always)
    private static func rotr64(_ x: UInt64, _ n: UInt64) -> UInt64 {
        (x &>> n) | (x &<< (64 &- n))
    }

    @inline(__always)
    private static func g64(
        _ v: inout [UInt64],
        _ a: Int,
        _ b: Int,
        _ c: Int,
        _ d: Int,
        _ x: UInt64,
        _ y: UInt64
    ) {
        v[a] = v[a] &+ v[b] &+ x
        v[d] = rotr64(v[d] ^ v[a], 32)
        v[c] = v[c] &+ v[d]
        v[b] = rotr64(v[b] ^ v[c], 24)
        v[a] = v[a] &+ v[b] &+ y
        v[d] = rotr64(v[d] ^ v[a], 16)
        v[c] = v[c] &+ v[d]
        v[b] = rotr64(v[b] ^ v[c], 63)
    }

    private static func compress64(
        _ h: inout [UInt64],
        _ block: [UInt8],
        _ offset: Int,
        _ t0: UInt64,
        _ t1: UInt64,
        _ isLast: Bool
    ) {
        var m = [UInt64](repeating: 0, count: 16)
        for i in 0..<16 {
            let base = offset + i * 8
            var word: UInt64 = UInt64(block[base])
            word |= UInt64(block[base + 1]) << 8
            word |= UInt64(block[base + 2]) << 16
            word |= UInt64(block[base + 3]) << 24
            word |= UInt64(block[base + 4]) << 32
            word |= UInt64(block[base + 5]) << 40
            word |= UInt64(block[base + 6]) << 48
            word |= UInt64(block[base + 7]) << 56
            m[i] = word
        }

        var v = [UInt64](repeating: 0, count: 16)
        for i in 0..<8 {
            v[i] = h[i]
            v[i + 8] = blake2bIV[i]
        }
        v[12] ^= t0
        v[13] ^= t1
        if isLast {
            v[14] = ~v[14]
        }

        for r in 0..<12 {
            let s = sigma[r]
            g64(&v, 0, 4, 8, 12, m[s[0]], m[s[1]])
            g64(&v, 1, 5, 9, 13, m[s[2]], m[s[3]])
            g64(&v, 2, 6, 10, 14, m[s[4]], m[s[5]])
            g64(&v, 3, 7, 11, 15, m[s[6]], m[s[7]])
            g64(&v, 0, 5, 10, 15, m[s[8]], m[s[9]])
            g64(&v, 1, 6, 11, 12, m[s[10]], m[s[11]])
            g64(&v, 2, 7, 8, 13, m[s[12]], m[s[13]])
            g64(&v, 3, 4, 9, 14, m[s[14]], m[s[15]])
        }

        for i in 0..<8 {
            h[i] ^= v[i] ^ v[i + 8]
        }
    }

    /// Computes an unkeyed BLAKE2b digest of `data` with output size `outputLength` (1...64 bytes).
    public static func blake2b(_ data: Data, outputLength: Int = 64) -> Data {
        precondition((1...64).contains(outputLength), "BLAKE2b outputLength must be 1...64")

        var h = blake2bIV
        h[0] ^= UInt64(0x01010000) ^ UInt64(outputLength)

        var bytes = [UInt8](data)
        let totalLen = bytes.count
        var offset = 0
        var t0: UInt64 = 0
        var t1: UInt64 = 0

        if totalLen > 128 {
            while totalLen - offset > 128 {
                let (newT0, overflow) = t0.addingReportingOverflow(128)
                t0 = newT0
                if overflow { t1 &+= 1 }
                compress64(&h, bytes, offset, t0, t1, false)
                offset += 128
            }
        }

        let remaining = totalLen - offset
        var lastBlock = [UInt8](repeating: 0, count: 128)
        if remaining > 0 {
            lastBlock.replaceSubrange(0..<remaining, with: bytes[offset..<totalLen])
        }
        let (finalT0, overflow) = t0.addingReportingOverflow(UInt64(remaining))
        t0 = finalT0
        if overflow { t1 &+= 1 }
        compress64(&h, lastBlock, 0, t0, t1, true)

        var out = Data(capacity: outputLength)
        for i in 0..<8 {
            var word = h[i].littleEndian
            withUnsafeBytes(of: &word) { raw in
                out.append(contentsOf: raw)
            }
        }
        bytes.removeAll(keepingCapacity: false)
        return Data(out.prefix(outputLength))
    }

    // MARK: - BLAKE2s

    private static let blake2sIV: [UInt32] = [
        0x6a09e667, 0xbb67ae85,
        0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c,
        0x1f83d9ab, 0x5be0cd19,
    ]

    @inline(__always)
    private static func rotr32(_ x: UInt32, _ n: UInt32) -> UInt32 {
        (x &>> n) | (x &<< (32 &- n))
    }

    @inline(__always)
    private static func g32(
        _ v: inout [UInt32],
        _ a: Int,
        _ b: Int,
        _ c: Int,
        _ d: Int,
        _ x: UInt32,
        _ y: UInt32
    ) {
        v[a] = v[a] &+ v[b] &+ x
        v[d] = rotr32(v[d] ^ v[a], 16)
        v[c] = v[c] &+ v[d]
        v[b] = rotr32(v[b] ^ v[c], 12)
        v[a] = v[a] &+ v[b] &+ y
        v[d] = rotr32(v[d] ^ v[a], 8)
        v[c] = v[c] &+ v[d]
        v[b] = rotr32(v[b] ^ v[c], 7)
    }

    private static func compress32(
        _ h: inout [UInt32],
        _ block: [UInt8],
        _ offset: Int,
        _ t0: UInt32,
        _ t1: UInt32,
        _ isLast: Bool
    ) {
        var m = [UInt32](repeating: 0, count: 16)
        for i in 0..<16 {
            let base = offset + i * 4
            m[i] =
                UInt32(block[base]) |
                (UInt32(block[base + 1]) << 8) |
                (UInt32(block[base + 2]) << 16) |
                (UInt32(block[base + 3]) << 24)
        }

        var v = [UInt32](repeating: 0, count: 16)
        for i in 0..<8 {
            v[i] = h[i]
            v[i + 8] = blake2sIV[i]
        }
        v[12] ^= t0
        v[13] ^= t1
        if isLast {
            v[14] = ~v[14]
        }

        for r in 0..<10 {
            let s = sigma[r]
            g32(&v, 0, 4, 8, 12, m[s[0]], m[s[1]])
            g32(&v, 1, 5, 9, 13, m[s[2]], m[s[3]])
            g32(&v, 2, 6, 10, 14, m[s[4]], m[s[5]])
            g32(&v, 3, 7, 11, 15, m[s[6]], m[s[7]])
            g32(&v, 0, 5, 10, 15, m[s[8]], m[s[9]])
            g32(&v, 1, 6, 11, 12, m[s[10]], m[s[11]])
            g32(&v, 2, 7, 8, 13, m[s[12]], m[s[13]])
            g32(&v, 3, 4, 9, 14, m[s[14]], m[s[15]])
        }

        for i in 0..<8 {
            h[i] ^= v[i] ^ v[i + 8]
        }
    }

    /// Computes an unkeyed BLAKE2s digest of `data` with output size `outputLength` (1...32 bytes).
    public static func blake2s(_ data: Data, outputLength: Int = 32) -> Data {
        precondition((1...32).contains(outputLength), "BLAKE2s outputLength must be 1...32")

        var h = blake2sIV
        h[0] ^= UInt32(0x01010000) ^ UInt32(outputLength)

        let bytes = [UInt8](data)
        let totalLen = bytes.count
        var offset = 0
        var t0: UInt32 = 0
        var t1: UInt32 = 0

        if totalLen > 64 {
            while totalLen - offset > 64 {
                let (newT0, overflow) = t0.addingReportingOverflow(64)
                t0 = newT0
                if overflow { t1 &+= 1 }
                compress32(&h, bytes, offset, t0, t1, false)
                offset += 64
            }
        }

        let remaining = totalLen - offset
        var lastBlock = [UInt8](repeating: 0, count: 64)
        if remaining > 0 {
            lastBlock.replaceSubrange(0..<remaining, with: bytes[offset..<totalLen])
        }
        let (finalT0, overflow) = t0.addingReportingOverflow(UInt32(remaining))
        t0 = finalT0
        if overflow { t1 &+= 1 }
        compress32(&h, lastBlock, 0, t0, t1, true)

        var out = Data(capacity: outputLength)
        for i in 0..<8 {
            var word = h[i].littleEndian
            withUnsafeBytes(of: &word) { raw in
                out.append(contentsOf: raw)
            }
        }
        return Data(out.prefix(outputLength))
    }

    /// Computes HMAC-BLAKE2s-256 (block size 64 bytes, output size 32 bytes).
    public static func hmacBlake2s(key: Data, data: Data) -> Data {
        let blockSize = 64
        var k = key.count > blockSize ? blake2s(key, outputLength: 32) : Data(key)
        if k.count < blockSize {
            k.append(Data(repeating: 0, count: blockSize - k.count))
        }

        var oPad = Data(count: blockSize)
        var iPad = Data(count: blockSize)
        for i in 0..<blockSize {
            let b = k[i]
            oPad[i] = b ^ 0x5c
            iPad[i] = b ^ 0x36
        }

        var inner = iPad
        inner.append(data)
        let innerHash = blake2s(inner, outputLength: 32)

        var outer = oPad
        outer.append(innerHash)
        return blake2s(outer, outputLength: 32)
    }
}
