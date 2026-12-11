import AppKit
import BitwardenLiteCore
import SwiftUI

struct BrowserSetupView: View {
    @ObservedObject var appState: AppState
    @State private var showAllBrowsers: Bool = false
    @State private var showCustomOrigins: Bool = false

    private var displayedBrowsers: [BrowserManifestManager.BrowserStatus] {
        if showAllBrowsers {
            return appState.browsers
        }
        return appState.browsers.filter {
            $0.isBrowserInstalled || $0.manifestState != .notInstalled
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Browser Native Messaging")
                        .font(.title3.weight(.semibold))
                    Text("Host binary: \(appState.hostBinaryPath)")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                        .textSelection(.enabled)
                }
                Spacer()
                Button("Connect All Detected") {
                    appState.installAllDetected()
                }
                .buttonStyle(.borderedProminent)
            }

            if let banner = appState.statusBanner {
                Text(banner)
                    .font(.caption)
                    .foregroundColor(.accentColor)
            }

            List {
                if displayedBrowsers.isEmpty {
                    Text("No supported browsers detected yet. Toggle \"Show all browsers\" or add a custom browser folder below.")
                        .font(.caption)
                        .foregroundColor(.secondary)
                } else {
                    ForEach(displayedBrowsers) { status in
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 6) {
                                    Text(status.browser.name)
                                        .font(.callout.weight(.medium))
                                    if !status.isBrowserInstalled {
                                        Text("Not Detected")
                                            .font(.caption2)
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 1)
                                            .background(Color.secondary.opacity(0.15))
                                            .cornerRadius(4)
                                    }
                                }
                                Text(stateDescription(status.manifestState))
                                    .font(.caption2)
                                    .foregroundColor(stateColor(status.manifestState))
                            }

                            Spacer()

                            switch status.manifestState {
                            case .connectedToBitwardenLite:
                                Button("Remove") {
                                    appState.removeManifest(for: status)
                                }
                                .buttonStyle(.bordered)
                            case .pointingElsewhere, .notInstalled:
                                Button(status.manifestState == .notInstalled ? "Connect" : "Switch to BitwardenLite") {
                                    appState.installManifest(for: status)
                                }
                                .buttonStyle(.borderedProminent)
                            }
                        }
                        .padding(.vertical, 2)
                    }
                }
            }
            .frame(minHeight: 240)

            HStack {
                Toggle("Show all browsers", isOn: $showAllBrowsers)
                    .font(.caption)

                Spacer()

                Button("Add Custom Browser Folder…") {
                    pickCustomBrowserFolder()
                }
                .font(.caption)

                Button("Custom Extension IDs") {
                    showCustomOrigins.toggle()
                }
                .font(.caption)
            }

            if showCustomOrigins {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Additional Chromium allowed_origins (one per line, e.g. chrome-extension://<id>/):")
                        .font(.caption2)
                        .foregroundColor(.secondary)
                    TextEditor(text: $appState.customExtensionOriginsText)
                        .font(.system(.caption, design: .monospaced))
                        .frame(height: 60)
                        .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.secondary.opacity(0.3)))
                    HStack {
                        Spacer()
                        Button("Save Origins") {
                            appState.saveCustomExtensionOrigins(appState.customExtensionOriginsText)
                        }
                        .font(.caption)
                    }
                }
            }

            Text("Note: Safari's Bitwarden extension already uses native macOS Touch ID directly without a Native Messaging host.")
                .font(.caption2)
                .foregroundColor(.secondary)
        }
        .padding(16)
        .frame(width: 560, height: 460)
        .onAppear {
            appState.refresh()
        }
    }

    private func stateDescription(_ state: BrowserManifestManager.ManifestState) -> String {
        switch state {
        case .connectedToBitwardenLite:
            return "Connected to BitwardenLite"
        case .pointingElsewhere(let path):
            return "Currently pointing to: \(path)"
        case .notInstalled:
            return "Not configured"
        }
    }

    private func stateColor(_ state: BrowserManifestManager.ManifestState) -> Color {
        switch state {
        case .connectedToBitwardenLite: return .green
        case .pointingElsewhere: return .orange
        case .notInstalled: return .secondary
        }
    }

    private func pickCustomBrowserFolder() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = false
        panel.message = "Select the browser's User Data directory (parent of NativeMessagingHosts)"
        if panel.runModal() == .OK, let url = panel.url {
            appState.addCustomBrowserDirectory(url)
        }
    }
}
