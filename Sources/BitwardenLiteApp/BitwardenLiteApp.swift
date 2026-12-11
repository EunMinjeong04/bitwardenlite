import SwiftUI

@main
struct BitwardenLiteApp: App {
    @StateObject private var appState = AppState()

    var body: some Scene {
        MenuBarExtra("BitwardenLite", systemImage: "lock.shield") {
            MenuBarContentView(appState: appState)
        }
        .menuBarExtraStyle(.window)

        Window("Add Bitwarden Account", id: "login") {
            LoginWindowView(appState: appState)
        }
        .windowResizability(.contentSize)

        Window("Browser Integration", id: "browsers") {
            BrowserSetupView(appState: appState)
        }
        .windowResizability(.contentSize)
    }
}
