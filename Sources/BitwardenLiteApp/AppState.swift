import BitwardenLiteCore
import Foundation
import ServiceManagement
import SwiftUI

@MainActor
final class AppState: ObservableObject {
    @Published var accounts: [StoredAccount] = []
    @Published var browsers: [BrowserManifestManager.BrowserStatus] = []
    @Published var touchIDAvailable: Bool = false
    @Published var allowPasswordFallback: Bool = false
    @Published var launchAtLogin: Bool = false
    @Published var statusBanner: String?
    @Published var customExtensionOriginsText: String = ""

    let accountStore = AccountStore()
    let keyStore = MacKeychainStore()
    let authenticator = TouchIDAuthenticator()
    let manifestManager = BrowserManifestManager()
    let hostBinaryPath: String

    init() {
        self.hostBinaryPath = BrowserManifestManager.defaultHostBinaryPath()
        refresh()
    }

    func refresh() {
        accounts = accountStore.loadAccounts()
        let config = accountStore.loadConfig()
        allowPasswordFallback = config.allowPasswordFallback
        customExtensionOriginsText = config.customExtensionOrigins.joined(separator: "\n")
        touchIDAvailable = authenticator.hardwareStatus(allowPasswordFallback: allowPasswordFallback) == .available
        browsers = manifestManager.inspectStatuses(
            hostBinaryPath: hostBinaryPath,
            customPaths: config.customBrowserPaths
        )
        launchAtLogin = SMAppService.mainApp.status == .enabled
    }

    func makeAuthClient() -> BitwardenAuthClient {
        let config = accountStore.loadConfig()
        return BitwardenAuthClient(deviceIdentifier: config.deviceIdentifier)
    }

    func saveAuthenticatedAccount(_ success: BitwardenAuthClient.LoginSuccess) throws {
        try keyStore.saveUserKey(success.userKey, forUserId: success.userId)
        let stored = StoredAccount(
            userId: success.userId,
            email: success.email,
            server: success.server,
            biometricEnabled: true
        )
        try accountStore.upsertAccount(stored)
        refresh()
        statusBanner = "Added \(success.email)"
    }

    func toggleBiometrics(for account: StoredAccount, enabled: Bool) {
        var updated = account
        updated.biometricEnabled = enabled
        do {
            try accountStore.upsertAccount(updated)
            refresh()
        } catch {
            statusBanner = error.localizedDescription
        }
    }

    func removeAccount(_ account: StoredAccount) {
        do {
            try keyStore.deleteUserKey(forUserId: account.userId)
            try accountStore.removeAccount(userId: account.userId)
            refresh()
            statusBanner = "Removed \(account.email)"
        } catch {
            statusBanner = error.localizedDescription
        }
    }

    func testTouchID(for account: StoredAccount) async {
        let ok = await authenticator.authenticate(
            reason: "Verify Touch ID for \(account.email)",
            allowPasswordFallback: allowPasswordFallback
        )
        guard ok else {
            statusBanner = "Touch ID canceled or failed"
            return
        }
        do {
            if var key = try keyStore.loadUserKey(forUserId: account.userId) {
                let bytesCount = key.count
                SecureBytes.wipe(&key)
                statusBanner = "Touch ID OK (\(bytesCount)-byte User Key unlocked from Keychain)"
            } else {
                statusBanner = "Touch ID OK, but User Key is missing from Keychain — please log in again"
            }
        } catch {
            statusBanner = "Keychain read error: \(error.localizedDescription)"
        }
    }

    func setAllowPasswordFallback(_ enabled: Bool) {
        var config = accountStore.loadConfig()
        config.allowPasswordFallback = enabled
        do {
            try accountStore.saveConfig(config)
            refresh()
        } catch {
            statusBanner = error.localizedDescription
        }
    }

    func setLaunchAtLogin(_ enabled: Bool) {
        do {
            if enabled {
                try SMAppService.mainApp.register()
            } else {
                try SMAppService.mainApp.unregister()
            }
            refresh()
        } catch {
            statusBanner = "Launch at Login error: \(error.localizedDescription)"
            launchAtLogin = SMAppService.mainApp.status == .enabled
        }
    }

    func installManifest(for status: BrowserManifestManager.BrowserStatus) {
        let config = accountStore.loadConfig()
        do {
            try manifestManager.installManifest(
                at: status.manifestURL,
                engine: status.browser.engine,
                hostBinaryPath: hostBinaryPath,
                extraChromeOrigins: config.customExtensionOrigins
            )
            refresh()
            statusBanner = "Connected \(status.browser.name)"
        } catch {
            statusBanner = "Failed for \(status.browser.name): \(error.localizedDescription)"
        }
    }

    func installAllDetected() {
        let config = accountStore.loadConfig()
        do {
            let count = try manifestManager.installAllDetected(
                hostBinaryPath: hostBinaryPath,
                extraChromeOrigins: config.customExtensionOrigins,
                customPaths: config.customBrowserPaths
            )
            refresh()
            statusBanner = "Connected \(count) detected browser(s)"
        } catch {
            statusBanner = error.localizedDescription
        }
    }

    func removeManifest(for status: BrowserManifestManager.BrowserStatus) {
        do {
            try manifestManager.removeManifest(at: status.manifestURL)
            refresh()
            statusBanner = "Disconnected \(status.browser.name)"
        } catch {
            statusBanner = error.localizedDescription
        }
    }

    func addCustomBrowserDirectory(_ url: URL) {
        var config = accountStore.loadConfig()
        let path = url.path
        if !config.customBrowserPaths.contains(path) {
            config.customBrowserPaths.append(path)
            try? accountStore.saveConfig(config)
            refresh()
        }
    }

    func saveCustomExtensionOrigins(_ rawText: String) {
        let lines = rawText
            .split(whereSeparator: \.isNewline)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        var config = accountStore.loadConfig()
        config.customExtensionOrigins = lines
        do {
            try accountStore.saveConfig(config)
            refresh()
            statusBanner = "Saved custom extension origins"
        } catch {
            statusBanner = error.localizedDescription
        }
    }

    var connectedBrowserCount: Int {
        browsers.filter { $0.manifestState == .connectedToBitwardenLite }.count
    }

    var installedBrowserCount: Int {
        browsers.filter { $0.isBrowserInstalled }.count
    }
}
