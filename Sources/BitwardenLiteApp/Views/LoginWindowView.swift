import BitwardenLiteCore
import SwiftUI

struct LoginWindowView: View {
    @ObservedObject var appState: AppState
    @Environment(\.dismiss) private var dismiss

    @State private var serverKind: ServerConfig.Kind = .us
    @State private var selfHostedURL: String = ""
    @State private var customIdentityURL: String = ""
    @State private var customApiURL: String = ""

    @State private var email: String = ""
    @State private var password: String = ""

    @State private var twoFactorPrompt: BitwardenAuthClient.TwoFactorPrompt?
    @State private var selectedProvider: BitwardenAuthClient.TwoFactorProvider = .authenticator
    @State private var twoFactorCode: String = ""
    @State private var rememberTwoFactor: Bool = true

    @State private var isLoading: Bool = false
    @State private var errorMessage: String?
    @State private var infoMessage: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Sign in to Bitwarden")
                .font(.title3.weight(.semibold))

            Text("Your master password is only used once to decrypt your User Key and store it in macOS Keychain behind Touch ID.")
                .font(.caption)
                .foregroundColor(.secondary)

            Form {
                Picker("Server", selection: $serverKind) {
                    ForEach(ServerConfig.Kind.allCases) { kind in
                        Text(kind.displayName).tag(kind)
                    }
                }

                if serverKind == .selfHosted {
                    TextField("Server Base URL", text: $selfHostedURL, prompt: Text("https://vault.example.com"))
                        .textFieldStyle(.roundedBorder)
                } else if serverKind == .custom {
                    TextField("Identity URL", text: $customIdentityURL, prompt: Text("https://identity.example.com"))
                        .textFieldStyle(.roundedBorder)
                    TextField("API URL", text: $customApiURL, prompt: Text("https://api.example.com"))
                        .textFieldStyle(.roundedBorder)
                }

                TextField("Email", text: $email, prompt: Text("you@example.com"))
                    .textFieldStyle(.roundedBorder)
                    .disabled(twoFactorPrompt != nil)

                SecureField("Master Password", text: $password)
                    .textFieldStyle(.roundedBorder)
                    .disabled(twoFactorPrompt != nil)

                if let prompt = twoFactorPrompt {
                    Divider()
                    Picker("2FA Method", selection: $selectedProvider) {
                        ForEach(prompt.providers, id: \.rawValue) { provider in
                            Text(provider.displayName).tag(provider)
                        }
                    }

                    if selectedProvider == .email {
                        HStack {
                            if let hint = prompt.emailHint {
                                Text("Code sent to \(hint)")
                                    .font(.caption)
                                    .foregroundColor(.secondary)
                            }
                            Spacer()
                            Button("Send Email Code") {
                                Task { await sendEmailCode() }
                            }
                            .disabled(isLoading)
                        }
                    }

                    TextField("Verification Code", text: $twoFactorCode, prompt: Text("6-digit code"))
                        .textFieldStyle(.roundedBorder)

                    Toggle("Remember this device", isOn: $rememberTwoFactor)
                }
            }
            .formStyle(.grouped)

            if let infoMessage {
                Text(infoMessage)
                    .font(.caption)
                    .foregroundColor(.green)
            }

            if let errorMessage {
                Text(errorMessage)
                    .font(.caption)
                    .foregroundColor(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }

            HStack {
                if twoFactorPrompt != nil {
                    Button("Back") {
                        twoFactorPrompt = nil
                        twoFactorCode = ""
                        errorMessage = nil
                    }
                    .disabled(isLoading)
                }

                Spacer()

                Button("Cancel") {
                    dismiss()
                }
                .keyboardShortcut(.cancelAction)

                Button {
                    Task { await submit() }
                } label: {
                    if isLoading {
                        ProgressView()
                            .controlSize(.small)
                            .padding(.horizontal, 8)
                    } else {
                        Text(twoFactorPrompt == nil ? "Sign In" : "Verify")
                    }
                }
                .keyboardShortcut(.defaultAction)
                .buttonStyle(.borderedProminent)
                .disabled(isLoading || !canSubmit)
            }
        }
        .padding(18)
        .frame(width: 440)
    }

    private var canSubmit: Bool {
        if email.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || password.isEmpty {
            return false
        }
        if serverKind == .selfHosted && selfHostedURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return false
        }
        if serverKind == .custom && (customIdentityURL.isEmpty || customApiURL.isEmpty) {
            return false
        }
        if twoFactorPrompt != nil && twoFactorCode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return false
        }
        return true
    }

    private func buildServerConfig() throws -> ServerConfig {
        switch serverKind {
        case .us:
            return .us
        case .eu:
            return .eu
        case .selfHosted:
            return try ServerConfig.selfHosted(baseURL: selfHostedURL)
        case .custom:
            return try ServerConfig.custom(identityURL: customIdentityURL, apiURL: customApiURL)
        }
    }

    private func submit() async {
        errorMessage = nil
        infoMessage = nil
        isLoading = true
        defer { isLoading = false }

        do {
            let server = try buildServerConfig()
            let client = appState.makeAuthClient()
            let twoFactorInput: BitwardenAuthClient.TwoFactorInput? = twoFactorPrompt.map { _ in
                BitwardenAuthClient.TwoFactorInput(
                    provider: selectedProvider,
                    token: twoFactorCode,
                    remember: rememberTwoFactor
                )
            }

            let outcome = try await client.login(
                email: email,
                password: password,
                server: server,
                twoFactor: twoFactorInput
            )

            switch outcome {
            case .authenticated(let success):
                try appState.saveAuthenticatedAccount(success)
                password = ""
                twoFactorCode = ""
                dismiss()

            case .twoFactorRequired(let prompt):
                twoFactorPrompt = prompt
                if let first = prompt.providers.first {
                    selectedProvider = first
                }
                infoMessage = "Two-factor authentication required."
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func sendEmailCode() async {
        errorMessage = nil
        infoMessage = nil
        isLoading = true
        defer { isLoading = false }

        do {
            let server = try buildServerConfig()
            let client = appState.makeAuthClient()
            try await client.sendTwoFactorEmail(email: email, password: password, server: server)
            infoMessage = "Verification email requested."
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
