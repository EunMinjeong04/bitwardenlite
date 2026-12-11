import Foundation

/// Pure-Swift RFC 9106 Argon2id (version 0x13, type 2) implementation.
///
/// Designed for zero external dependencies on macOS while maintaining exact
/// compliance with RFC 9106 test vectors and Bitwarden SDK KDF behavior.
public enum Argon2id {
    public enum Error: Swift.Error, LocalizedError {
        case invalidParameters(String)

        public var errorDescription: String? {
            switch self {
            case .invalidParameters(let msg):
                return "Invalid Argon2id parameters: \(msg)"
            }
        }
    }

    private static let version: UInt32 = 0x13
    private static let typeArgon2id: UInt32 = 2
    private static let syncPoints = 4
    private static let qwordsInBlock = 128
    private static let blockSizeBytes = 1024

    /// Derives a key of length `tagLength` bytes using Argon2id v13.
    public static func derive(
        password: Data,
        salt: Data,
        iterations: Int,
        memoryKiB: Int,
        parallelism: Int,
        tagLength: Int = 32
    ) throws -> Data {
        guard parallelism >= 1 else {
            throw Error.invalidParameters("parallelism must be >= 1")
        }
        guard iterations >= 1 else {
            throw Error.invalidParameters("iterations must be >= 1")
        }
        guard memoryKiB >= 8 * parallelism else {
            throw Error.invalidParameters("memoryKiB must be >= 8 * parallelism")
        }
        guard tagLength >= 4 else {
            throw Error.invalidParameters("tagLength must be >= 4")
        }

        let lanes = parallelism
        // Total 1KiB blocks rounded down to multiple of 4 * lanes (RFC 9106 §3.2)
        var memoryBlocks = memoryKiB
        if memoryBlocks < 2 * syncPoints * lanes {
            memoryBlocks = 2 * syncPoints * lanes
        }
        let segmentLength = memoryBlocks / (lanes * syncPoints)
        let laneLength = segmentLength * syncPoints
        let totalBlocks = laneLength * lanes

        // H0 = BLAKE2b-64(p || T || m || t || v || y || len(P) || P || len(S) || S || len(K) || K || len(X) || X)
        var h0Input = Data()
        appendLE32(&h0Input, UInt32(lanes))
        appendLE32(&h0Input, UInt32(tagLength))
        appendLE32(&h0Input, UInt32(memoryKiB))
        appendLE32(&h0Input, UInt32(iterations))
        appendLE32(&h0Input, version)
        appendLE32(&h0Input, typeArgon2id)
        appendLE32(&h0Input, UInt32(password.count))
        h0Input.append(password)
        appendLE32(&h0Input, UInt32(salt.count))
        h0Input.append(salt)
        appendLE32(&h0Input, 0) // secret length
        appendLE32(&h0Input, 0) // associated data length

        let h0 = Blake2.blake2b(h0Input, outputLength: 64)
        SecureBytes.wipe(&h0Input)

        // Allocate all memory blocks contiguously as UInt64 words.
        let totalWords = totalBlocks * qwordsInBlock
        let memory = UnsafeMutablePointer<UInt64>.allocate(capacity: totalWords)
        memory.initialize(repeating: 0, count: totalWords)
        defer {
            memory.initialize(repeating: 0, count: totalWords)
            memory.deallocate()
        }

        // Initialize block 0 and block 1 of each lane: H'(H0 || le32(0/1) || le32(lane))
        for lane in 0..<lanes {
            for blockIdx in 0..<2 {
                var seed = Data(capacity: 72)
                seed.append(h0)
                appendLE32(&seed, UInt32(blockIdx))
                appendLE32(&seed, UInt32(lane))
                let blockBytes = variableLengthHash(seed, outputLength: blockSizeBytes)
                let dst = memory + ((lane * laneLength + blockIdx) * qwordsInBlock)
                loadBlock(blockBytes, into: dst)
            }
        }

        let tmpBlock = UnsafeMutablePointer<UInt64>.allocate(capacity: qwordsInBlock)
        let refBlock = UnsafeMutablePointer<UInt64>.allocate(capacity: qwordsInBlock)
        let addrInput = UnsafeMutablePointer<UInt64>.allocate(capacity: qwordsInBlock)
        let addrZero = UnsafeMutablePointer<UInt64>.allocate(capacity: qwordsInBlock)
        let addrOut = UnsafeMutablePointer<UInt64>.allocate(capacity: qwordsInBlock)
        defer {
            tmpBlock.initialize(repeating: 0, count: qwordsInBlock); tmpBlock.deallocate()
            refBlock.initialize(repeating: 0, count: qwordsInBlock); refBlock.deallocate()
            addrInput.initialize(repeating: 0, count: qwordsInBlock); addrInput.deallocate()
            addrZero.initialize(repeating: 0, count: qwordsInBlock); addrZero.deallocate()
            addrOut.initialize(repeating: 0, count: qwordsInBlock); addrOut.deallocate()
        }

        // Fill segments pass-by-pass, slice-by-slice.
        for pass in 0..<iterations {
            for slice in 0..<syncPoints {
                let dataIndependent = (pass == 0 && slice < syncPoints / 2)
                let startIdx = (pass == 0 && slice == 0) ? 2 : 0

                for lane in 0..<lanes {
                    var addressCounter: UInt64 = 0
                    if dataIndependent {
                        addrZero.initialize(repeating: 0, count: qwordsInBlock)
                        addrInput.initialize(repeating: 0, count: qwordsInBlock)
                        addrInput[0] = UInt64(pass)
                        addrInput[1] = UInt64(lane)
                        addrInput[2] = UInt64(slice)
                        addrInput[3] = UInt64(totalBlocks)
                        addrInput[4] = UInt64(iterations)
                        addrInput[5] = UInt64(typeArgon2id)
                    }

                    for idx in startIdx..<segmentLength {
                        let curOffset = slice * segmentLength + idx
                        let prevOffset = curOffset == 0 ? (laneLength - 1) : (curOffset - 1)

                        let curPtr = memory + ((lane * laneLength + curOffset) * qwordsInBlock)
                        let prevPtr = memory + ((lane * laneLength + prevOffset) * qwordsInBlock)

                        let pseudoRand: UInt64
                        if dataIndependent {
                            if idx % qwordsInBlock == 0 || (pass == 0 && slice == 0 && idx == 2) {
                                addressCounter &+= 1
                                addrInput[6] = addressCounter
                                fillBlock(prev: addrZero, ref: addrInput, out: addrOut, tmp: tmpBlock, xorMode: false)
                                fillBlock(prev: addrZero, ref: addrOut, out: addrOut, tmp: tmpBlock, xorMode: false)
                            }
                            pseudoRand = addrOut[idx % qwordsInBlock]
                        } else {
                            pseudoRand = prevPtr[0]
                        }

                        let j1 = UInt32(truncatingIfNeeded: pseudoRand)
                        let j2 = UInt32(truncatingIfNeeded: pseudoRand >> 32)

                        var refLane = Int(j2 % UInt32(lanes))
                        if pass == 0 && slice == 0 {
                            refLane = lane
                        }

                        let refAreaSize: Int
                        if pass == 0 {
                            if slice == 0 {
                                refAreaSize = idx - 1
                            } else if refLane == lane {
                                refAreaSize = slice * segmentLength + idx - 1
                            } else {
                                refAreaSize = slice * segmentLength - (idx == 0 ? 1 : 0)
                            }
                        } else {
                            if refLane == lane {
                                refAreaSize = laneLength - segmentLength + idx - 1
                            } else {
                                refAreaSize = laneLength - segmentLength - (idx == 0 ? 1 : 0)
                            }
                        }

                        var relativePos = UInt64(j1)
                        relativePos = (relativePos &* relativePos) >> 32
                        relativePos = UInt64(refAreaSize) &- 1 &- ((UInt64(refAreaSize) &* relativePos) >> 32)

                        let startPos = (pass != 0 && slice != syncPoints - 1) ? (slice + 1) * segmentLength : 0
                        let refIndex = (startPos + Int(relativePos)) % laneLength

                        let targetRefPtr = memory + ((refLane * laneLength + refIndex) * qwordsInBlock)
                        fillBlock(
                            prev: prevPtr,
                            ref: targetRefPtr,
                            out: curPtr,
                            tmp: tmpBlock,
                            xorMode: pass != 0
                        )
                    }
                }
            }
        }

        // Finalize: XOR the last block of each lane
        let finalBlock = UnsafeMutablePointer<UInt64>.allocate(capacity: qwordsInBlock)
        defer {
            finalBlock.initialize(repeating: 0, count: qwordsInBlock)
            finalBlock.deallocate()
        }
        finalBlock.initialize(from: memory + ((laneLength - 1) * qwordsInBlock), count: qwordsInBlock)
        for lane in 1..<lanes {
            let laneEnd = memory + ((lane * laneLength + laneLength - 1) * qwordsInBlock)
            for i in 0..<qwordsInBlock {
                finalBlock[i] ^= laneEnd[i]
            }
        }

        var finalBytes = Data(count: blockSizeBytes)
        finalBytes.withUnsafeMutableBytes { raw in
            let ptr = raw.bindMemory(to: UInt64.self)
            for i in 0..<qwordsInBlock {
                ptr[i] = finalBlock[i].littleEndian
            }
        }
        let result = variableLengthHash(finalBytes, outputLength: tagLength)
        SecureBytes.wipe(&finalBytes)
        return result
    }

    // MARK: - RFC 9106 Primitives

    private static func variableLengthHash(_ input: Data, outputLength: Int) -> Data {
        var prefix = Data()
        appendLE32(&prefix, UInt32(outputLength))
        prefix.append(input)

        if outputLength <= 64 {
            return Blake2.blake2b(prefix, outputLength: outputLength)
        }

        var result = Data(capacity: outputLength)
        var v = Blake2.blake2b(prefix, outputLength: 64)
        result.append(v.prefix(32))

        var remaining = outputLength - 32
        while remaining > 64 {
            v = Blake2.blake2b(v, outputLength: 64)
            result.append(v.prefix(32))
            remaining -= 32
        }

        let last = Blake2.blake2b(v, outputLength: remaining)
        result.append(last)
        return result
    }

    private static func loadBlock(_ data: Data, into dst: UnsafeMutablePointer<UInt64>) {
        data.withUnsafeBytes { raw in
            let base = raw.bindMemory(to: UInt8.self).baseAddress!
            for i in 0..<qwordsInBlock {
                let o = i * 8
                var word: UInt64 = UInt64(base[o])
                word |= UInt64(base[o + 1]) << 8
                word |= UInt64(base[o + 2]) << 16
                word |= UInt64(base[o + 3]) << 24
                word |= UInt64(base[o + 4]) << 32
                word |= UInt64(base[o + 5]) << 40
                word |= UInt64(base[o + 6]) << 48
                word |= UInt64(base[o + 7]) << 56
                dst[i] = word
            }
        }
    }

    @inline(__always)
    private static func fBlaMka(_ x: UInt64, _ y: UInt64) -> UInt64 {
        let m: UInt64 = 0xFFFFFFFF
        let xy = (x & m) &* (y & m)
        return x &+ y &+ 2 &* xy
    }

    @inline(__always)
    private static func rotr64(_ x: UInt64, _ n: UInt64) -> UInt64 {
        (x &>> n) | (x &<< (64 &- n))
    }

    @inline(__always)
    private static func g(
        _ v: UnsafeMutablePointer<UInt64>,
        _ a: Int,
        _ b: Int,
        _ c: Int,
        _ d: Int
    ) {
        v[a] = fBlaMka(v[a], v[b])
        v[d] = rotr64(v[d] ^ v[a], 32)
        v[c] = fBlaMka(v[c], v[d])
        v[b] = rotr64(v[b] ^ v[c], 24)
        v[a] = fBlaMka(v[a], v[b])
        v[d] = rotr64(v[d] ^ v[a], 16)
        v[c] = fBlaMka(v[c], v[d])
        v[b] = rotr64(v[b] ^ v[c], 63)
    }

    @inline(__always)
    private static func permute(_ b: UnsafeMutablePointer<UInt64>, step: Int, stride: Int) {
        g(b, 0 * stride, 4 * stride, 8 * stride, 12 * stride)
        // Unused helper signature placeholder; explicit index permutation below avoids overhead.
        _ = step
    }

    @inline(__always)
    private static func applyP(
        _ s: UnsafeMutablePointer<UInt64>,
        _ i0: Int, _ i1: Int, _ i2: Int, _ i3: Int,
        _ i4: Int, _ i5: Int, _ i6: Int, _ i7: Int,
        _ i8: Int, _ i9: Int, _ i10: Int, _ i11: Int,
        _ i12: Int, _ i13: Int, _ i14: Int, _ i15: Int
    ) {
        g(s, i0, i4, i8, i12)
        g(s, i1, i5, i9, i13)
        g(s, i2, i6, i10, i14)
        g(s, i3, i7, i11, i15)
        g(s, i0, i5, i10, i15)
        g(s, i1, i6, i11, i12)
        g(s, i2, i7, i8, i13)
        g(s, i3, i4, i9, i14)
    }

    private static func fillBlock(
        prev: UnsafeMutablePointer<UInt64>,
        ref: UnsafeMutablePointer<UInt64>,
        out: UnsafeMutablePointer<UInt64>,
        tmp: UnsafeMutablePointer<UInt64>,
        xorMode: Bool
    ) {
        // R = prev XOR ref; store R in tmp, and keep copy in state to XOR at the end.
        for i in 0..<qwordsInBlock {
            tmp[i] = prev[i] ^ ref[i]
        }

        // Preserve R before permutation in case out aliases prev or ref, or for final XOR.
        var rCopy = [UInt64](repeating: 0, count: qwordsInBlock)
        for i in 0..<qwordsInBlock {
            rCopy[i] = tmp[i]
        }

        // Row-wise P
        for row in 0..<8 {
            let b = row * 16
            applyP(
                tmp,
                b + 0, b + 1, b + 2, b + 3,
                b + 4, b + 5, b + 6, b + 7,
                b + 8, b + 9, b + 10, b + 11,
                b + 12, b + 13, b + 14, b + 15
            )
        }

        // Column-wise P
        for col in 0..<8 {
            let c = col * 2
            applyP(
                tmp,
                c + 0, c + 1, c + 16, c + 17,
                c + 32, c + 33, c + 48, c + 49,
                c + 64, c + 65, c + 80, c + 81,
                c + 96, c + 97, c + 112, c + 113
            )
        }

        if xorMode {
            for i in 0..<qwordsInBlock {
                out[i] = out[i] ^ rCopy[i] ^ tmp[i]
            }
        } else {
            for i in 0..<qwordsInBlock {
                out[i] = rCopy[i] ^ tmp[i]
            }
        }
    }

    @inline(__always)
    private static func appendLE32(_ data: inout Data, _ value: UInt32) {
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }
}
