import BitwardenLiteCore
import Foundation

/// Headless Native Messaging Host spawned on demand by Chrome/Firefox/etc.
///
/// IMPORTANT: `stdout` is strictly reserved for 4-byte length-prefixed Native Messaging JSON frames.
/// All diagnostics go exclusively to `~/Library/Logs/BitwardenLite/host.log`.
private final class HostLogger {
    private let fileHandle: FileHandle?
    private let lock = NSLock()
    private let dateFormatter: ISO8601DateFormatter

    init() {
        let fm = FileManager.default
        let logDir = fm.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Logs/BitwardenLite", isDirectory: true)
        try? fm.createDirectory(at: logDir, withIntermediateDirectories: true)
        let logURL = logDir.appendingPathComponent("host.log")
        if !fm.fileExists(atPath: logURL.path) {
            fm.createFile(atPath: logURL.path, contents: nil)
        }
        self.fileHandle = try? FileHandle(forWritingTo: logURL)
        self.fileHandle?.seekToEndOfFile()
        self.dateFormatter = ISO8601DateFormatter()
    }

    func log(_ message: String) {
        lock.lock()
        defer { lock.unlock() }
        let line = "[\(dateFormatter.string(from: Date()))] [pid \(ProcessInfo.processInfo.processIdentifier)] \(message)\n"
        if let data = line.data(using: .utf8) {
            fileHandle?.write(data)
        }
    }
}

@main
struct BitwardenLiteHostMain {
    static func main() async {
        let logger = HostLogger()
        logger.log("bitwarden-lite-host started with args: \(CommandLine.arguments.dropFirst())")

        let accountStore = AccountStore()
        let keyStore = MacKeychainStore()
        let authenticator = TouchIDAuthenticator()

        let router = NativeMessagingRouter(
            accountProvider: { accountStore.loadAccounts() },
            keyStore: keyStore,
            biometrics: authenticator,
            allowPasswordFallbackProvider: { accountStore.loadConfig().allowPasswordFallback },
            log: { msg in logger.log(msg) }
        )

        await router.runStdioLoop()
        logger.log("bitwarden-lite-host exiting")
    }
}
