import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Utilities for securely zeroing sensitive byte buffers in memory.
public enum SecureBytes {
    /// Overwrites all bytes of `data` with zeros and resets it to empty.
    public static func wipe(_ data: inout Data) {
        guard !data.isEmpty else { return }
        let count = data.count
        data.withUnsafeMutableBytes { rawBuffer in
            guard let baseAddress = rawBuffer.baseAddress else { return }
            #if canImport(Darwin)
            memset_s(baseAddress, count, 0, count)
            #else
            memset(baseAddress, 0, count)
            #endif
        }
        data = Data()
    }

    /// Constant-time comparison of two equally sized byte buffers.
    public static func constantTimeEqual(_ lhs: Data, _ rhs: Data) -> Bool {
        guard lhs.count == rhs.count else { return false }
        var diff: UInt8 = 0
        for (a, b) in zip(lhs, rhs) {
            diff |= (a ^ b)
        }
        return diff == 0
    }
}
