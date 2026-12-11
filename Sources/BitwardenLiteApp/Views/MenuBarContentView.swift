import BitwardenLiteCore
import SwiftUI

struct MenuBarContentView: View {
    @ObservedObject var appState: AppState
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            headerView

            Divider()

            accountsSection

            if let banner = appState.statusBanner {
                Text(banner)
                    .font(.caption)
                    .foregroundColor(.secondary)
                    .lineLimit(3)
            }

            Divider()

            actionsSection

            Divider()

            preferencesSection
        }
        .padding(14)
        .frame(width: 340)
        .onAppear {
            appState.refresh()
        }
    }

    private var headerView: some View {
        HStack(spacing: 10) {
            Image(systemName: "lock.shield.fill")
                .font(.title2)
                .foregroundColor(.accentColor)

            VStack(alignment: .leading, spacing: 2) {
                Text("BitwardenLite")
                    .font(.headline)
                HStack(spacing: 6) {
                    Circle()
                        .fill(appState.touchIDAvailable ? Color.green : Color.orange)
                        .frame(width: 7, height: 7)
                    Text(appState.touchIDAvailable ? "Touch ID Ready" : "Biometrics Unavailable")
                        .font(.caption)
                        .foregroundColor(.secondary)
                    Text("•")
                        .font(.caption)
                        .foregroundColor(.secondary)
                    Text("\(appState.connectedBrowserCount) Browser(s)")
                        .font(.caption)
                        .foregroundColor(.secondary)
                }
            }

            Spacer()

            Button {
                appState.refresh()
            } label: {
                Image(systemName: "arrow.clockwise")
            }
            .buttonStyle(.borderless)
            .help("Refresh status")
        }
    }

    private var accountsSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Accounts")
                    .font(.subheadline.weight(.semibold))
                Spacer()
                Button("Add Account…") {
                    NSApp.activate(ignoringOtherApps: true)
                    openWindow(id: "login")
                }
                .buttonStyle(.link)
            }

            if appState.accounts.isEmpty {
                Text("No accounts configured yet. Add an account to store its User Key in macOS Keychain for browser Touch ID unlock.")
                    .font(.caption)
                    .foregroundColor(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            } else {
                ForEach(appState.accounts) { account in
                    HStack(spacing: 8) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(account.email)
                                .font(.callout.weight(.medium))
                                .lineLimit(1)
                            Text(account.server.displayLabel)
                                .font(.caption2)
                                .foregroundColor(.secondary)
                                .lineLimit(1)
                        }

                        Spacer()

                        Toggle("", isOn: Binding(
                            get: { account.biometricEnabled },
                            set: { appState.toggleBiometrics(for: account, enabled: $0) }
                        ))
                        .toggleStyle(.switch)
                        .labelsHidden()
                        .help("Enable Touch ID for browser extensions")

                        Button {
                            Task { await appState.testTouchID(for: account) }
                        } label: {
                            Image(systemName: "touchid")
                        }
                        .buttonStyle(.borderless)
                        .help("Test Touch ID & Keychain unlock")

                        Button {
                            appState.removeAccount(account)
                        } label: {
                            Image(systemName: "trash")
                                .foregroundColor(.red)
                        }
                        .buttonStyle(.borderless)
                        .help("Remove account and delete Keychain key")
                    }
                    .padding(8)
                    .background(Color.secondary.opacity(0.08))
                    .cornerRadius(8)
                }
            }
        }
    }

    private var actionsSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            Button {
                NSApp.activate(ignoringOtherApps: true)
                openWindow(id: "browsers")
            } label: {
                HStack {
                    Image(systemName: "puzzlepiece.extension")
                    Text("Browser Integration…")
                    Spacer()
                    Text("\(appState.connectedBrowserCount)/\(appState.installedBrowserCount)")
                        .font(.caption)
                        .foregroundColor(.secondary)
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.regular)

            Text("Browsers launch the lightweight host on demand—you can quit this menu bar app anytime without breaking Touch ID.")
                .font(.caption2)
                .foregroundColor(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var preferencesSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            Toggle("Allow System Password Fallback", isOn: Binding(
                get: { appState.allowPasswordFallback },
                set: { appState.setAllowPasswordFallback($0) }
            ))
            .font(.caption)

            Toggle("Launch at Login", isOn: Binding(
                get: { appState.launchAtLogin },
                set: { appState.setLaunchAtLogin($0) }
            ))
            .font(.caption)

            HStack {
                Spacer()
                Button("Quit BitwardenLite") {
                    NSApplication.shared.terminate(nil)
                }
                .buttonStyle(.borderless)
                .font(.caption)
                .foregroundColor(.secondary)
            }
        }
    }
}
