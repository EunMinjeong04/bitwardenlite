import Foundation
import LocalAuthentication

public enum BiometricHardwareStatus: Equatable, Sendable {
    case available
    case unavailable
}

/// Abstraction over macOS Touch ID / LocalAuthentication so IPC flows are testable without UI prompts.
public protocol BiometricAuthenticating: Sendable {
    func hardwareStatus(allowPasswordFallback: Bool) -> BiometricHardwareStatus
    func authenticate(reason: String, allowPasswordFallback: Bool) async -> Bool
}

/// macOS LocalAuthentication Touch ID authenticator.
public final class TouchIDAuthenticator: BiometricAuthenticating, @unchecked Sendable {
    public init() {}

    public func hardwareStatus(allowPasswordFallback: Bool = false) -> BiometricHardwareStatus {
        let context = LAContext()
        var error: NSError?
        let policy: LAPolicy = allowPasswordFallback
            ? .deviceOwnerAuthentication
            : .deviceOwnerAuthenticationWithBiometrics
        if context.canEvaluatePolicy(policy, error: &error) {
            return .available
        }
        return .unavailable
    }

    public func authenticate(reason: String, allowPasswordFallback: Bool = false) async -> Bool {
        let context = LAContext()
        // Never reuse a previous Touch ID unlock across requests.
        context.touchIDAuthenticationAllowableReuseDuration = 0
        if !allowPasswordFallback {
            context.localizedFallbackTitle = ""
        }

        let policy: LAPolicy = allowPasswordFallback
            ? .deviceOwnerAuthentication
            : .deviceOwnerAuthenticationWithBiometrics

        var authError: NSError?
        guard context.canEvaluatePolicy(policy, error: &authError) else {
            return false
        }

        return await withCheckedContinuation { continuation in
            context.evaluatePolicy(policy, localizedReason: reason) { success, _ in
                continuation.resume(returning: success)
            }
        }
    }
}
