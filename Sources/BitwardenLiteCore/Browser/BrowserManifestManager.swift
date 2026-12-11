import Foundation

/// Manages `com.8bit.bitwarden.json` Native Messaging host manifests for Chromium- and Gecko-based
/// browsers on macOS.
public final class BrowserManifestManager {
    public enum Engine: String, Codable, Sendable {
        case chromium
        case gecko
    }

    public struct BrowserDefinition: Identifiable, Equatable, Hashable, Sendable {
        public let id: String
        public let name: String
        public let engine: Engine
        /// Relative path under `~/Library/Application Support/` where `NativeMessagingHosts/` lives.
        public let supportSubpath: String
        /// Additional detection paths under `~/Library/Application Support/` (e.g., Firefox stores profiles in `Firefox/` while reading NMH from `Mozilla/`).
        public let detectSubpaths: [String]

        public init(
            id: String,
            name: String,
            engine: Engine,
            supportSubpath: String,
            detectSubpaths: [String]? = nil
        ) {
            self.id = id
            self.name = name
            self.engine = engine
            self.supportSubpath = supportSubpath
            self.detectSubpaths = detectSubpaths ?? [supportSubpath]
        }
    }

    public enum ManifestState: Equatable, Sendable {
        case connectedToBitwardenLite
        case pointingElsewhere(path: String)
        case notInstalled
    }

    public struct BrowserStatus: Identifiable, Equatable, Sendable {
        public var id: String { browser.id }
        public let browser: BrowserDefinition
        public let isBrowserInstalled: Bool
        public let manifestState: ManifestState
        public let manifestURL: URL
    }

    public static let manifestFileName = "com.8bit.bitwarden.json"

    public static let officialChromeOrigins: [String] = [
        "chrome-extension://nngceckbapebfimnlniiiahkandclblb/", // Chrome
        "chrome-extension://hccnnhgbibccigepcmlgppchkpfdophk/", // Chrome Beta
        "chrome-extension://jbkfoedolllekgbhcbcoahefnbanhhlh/", // Edge
        "chrome-extension://ccnckbpmaceehanjmeomladnmlffdjgn/", // Opera
    ]

    public static let officialFirefoxExtensions: [String] = [
        "{446900e4-71c2-419f-a6a7-df9c091e268b}",
    ]

    public static let knownBrowsers: [BrowserDefinition] = [
        // Chromium-based browsers
        BrowserDefinition(id: "chrome", name: "Google Chrome", engine: .chromium, supportSubpath: "Google/Chrome"),
        BrowserDefinition(id: "chrome-beta", name: "Google Chrome Beta", engine: .chromium, supportSubpath: "Google/Chrome Beta"),
        BrowserDefinition(id: "chrome-dev", name: "Google Chrome Dev", engine: .chromium, supportSubpath: "Google/Chrome Dev"),
        BrowserDefinition(id: "chrome-canary", name: "Google Chrome Canary", engine: .chromium, supportSubpath: "Google/Chrome Canary"),
        BrowserDefinition(id: "edge", name: "Microsoft Edge", engine: .chromium, supportSubpath: "Microsoft Edge"),
        BrowserDefinition(id: "edge-beta", name: "Microsoft Edge Beta", engine: .chromium, supportSubpath: "Microsoft Edge Beta"),
        BrowserDefinition(id: "edge-dev", name: "Microsoft Edge Dev", engine: .chromium, supportSubpath: "Microsoft Edge Dev"),
        BrowserDefinition(id: "edge-canary", name: "Microsoft Edge Canary", engine: .chromium, supportSubpath: "Microsoft Edge Canary"),
        BrowserDefinition(id: "brave", name: "Brave", engine: .chromium, supportSubpath: "BraveSoftware/Brave-Browser"),
        BrowserDefinition(id: "brave-beta", name: "Brave Beta", engine: .chromium, supportSubpath: "BraveSoftware/Brave-Browser-Beta"),
        BrowserDefinition(id: "brave-nightly", name: "Brave Nightly", engine: .chromium, supportSubpath: "BraveSoftware/Brave-Browser-Nightly"),
        BrowserDefinition(id: "arc", name: "Arc", engine: .chromium, supportSubpath: "Arc/User Data"),
        BrowserDefinition(id: "chromium", name: "Chromium", engine: .chromium, supportSubpath: "Chromium"),
        BrowserDefinition(id: "vivaldi", name: "Vivaldi", engine: .chromium, supportSubpath: "Vivaldi"),
        BrowserDefinition(id: "opera", name: "Opera", engine: .chromium, supportSubpath: "com.operasoftware.Opera"),
        BrowserDefinition(id: "dia", name: "Dia", engine: .chromium, supportSubpath: "Dia/User Data"),
        BrowserDefinition(id: "helium", name: "Helium", engine: .chromium, supportSubpath: "net.imput.helium"),
        BrowserDefinition(id: "arbalete", name: "Arbalete", engine: .chromium, supportSubpath: "Arbalete"),
        BrowserDefinition(id: "arbalete-dev", name: "Arbalete Dev", engine: .chromium, supportSubpath: "Arbalete Dev"),

        // Gecko-based browsers
        BrowserDefinition(
            id: "firefox",
            name: "Firefox",
            engine: .gecko,
            supportSubpath: "Mozilla",
            detectSubpaths: ["Firefox", "Mozilla"]
        ),
        BrowserDefinition(id: "zen", name: "Zen Browser", engine: .gecko, supportSubpath: "Zen"),
        BrowserDefinition(id: "librewolf", name: "LibreWolf", engine: .gecko, supportSubpath: "LibreWolf"),
        BrowserDefinition(id: "waterfox", name: "Waterfox", engine: .gecko, supportSubpath: "Waterfox"),
    ]

    public let appSupportBaseURL: URL
    private let fileManager: FileManager

    public init(
        appSupportBaseURL: URL = BrowserManifestManager.defaultAppSupportBaseURL,
        fileManager: FileManager = .default
    ) {
        self.appSupportBaseURL = appSupportBaseURL
        self.fileManager = fileManager
    }

    public static var defaultAppSupportBaseURL: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/Application Support")
    }

    public static func defaultHostBinaryPath() -> String {
        if let execURL = Bundle.main.executableURL?.resolvingSymlinksInPath() {
            let sibling = execURL.deletingLastPathComponent().appendingPathComponent("bitwarden-lite-host").path
            if FileManager.default.fileExists(atPath: sibling) {
                return sibling
            }
        }
        return "/Applications/BitwardenLite.app/Contents/MacOS/bitwarden-lite-host"
    }

    public func manifestURL(for browser: BrowserDefinition) -> URL {
        appSupportBaseURL
            .appendingPathComponent(browser.supportSubpath, isDirectory: true)
            .appendingPathComponent("NativeMessagingHosts", isDirectory: true)
            .appendingPathComponent(Self.manifestFileName)
    }

    public func inspectStatuses(
        hostBinaryPath: String,
        customPaths: [String] = []
    ) -> [BrowserStatus] {
        var allBrowsers = Self.knownBrowsers
        for (idx, customPath) in customPaths.enumerated() {
            let url = URL(fileURLWithPath: customPath)
            allBrowsers.append(
                BrowserDefinition(
                    id: "custom-\(idx)",
                    name: "Custom (\(url.lastPathComponent))",
                    engine: .chromium,
                    supportSubpath: customPath
                )
            )
        }

        return allBrowsers.map { browser in
            let isCustom = browser.id.hasPrefix("custom-")
            let browserDirURL: URL
            let mURL: URL
            let detected: Bool

            if isCustom {
                browserDirURL = URL(fileURLWithPath: browser.supportSubpath, isDirectory: true)
                mURL = browserDirURL
                    .appendingPathComponent("NativeMessagingHosts", isDirectory: true)
                    .appendingPathComponent(Self.manifestFileName)
                detected = fileManager.fileExists(atPath: browserDirURL.path)
            } else {
                mURL = manifestURL(for: browser)
                detected = browser.detectSubpaths.contains { subpath in
                    fileManager.fileExists(atPath: appSupportBaseURL.appendingPathComponent(subpath).path)
                }
            }

            let state = readManifestState(at: mURL, expectedHostPath: hostBinaryPath)
            return BrowserStatus(
                browser: browser,
                isBrowserInstalled: detected,
                manifestState: state,
                manifestURL: mURL
            )
        }
    }

    public func readManifestState(at url: URL, expectedHostPath: String) -> ManifestState {
        guard let data = try? Data(contentsOf: url),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let configuredPath = json["path"] as? String else {
            return .notInstalled
        }
        if configuredPath == expectedHostPath {
            return .connectedToBitwardenLite
        }
        return .pointingElsewhere(path: configuredPath)
    }

    public func buildManifestObject(
        for engine: Engine,
        hostBinaryPath: String,
        extraChromeOrigins: [String] = []
    ) -> [String: Any] {
        switch engine {
        case .chromium:
            var origins = Self.officialChromeOrigins
            for extra in extraChromeOrigins where !origins.contains(extra) {
                origins.append(extra)
            }
            return [
                "name": "com.8bit.bitwarden",
                "description": "BitwardenLite desktop <-> browser bridge",
                "path": hostBinaryPath,
                "type": "stdio",
                "allowed_origins": origins,
            ]
        case .gecko:
            return [
                "name": "com.8bit.bitwarden",
                "description": "BitwardenLite desktop <-> browser bridge",
                "path": hostBinaryPath,
                "type": "stdio",
                "allowed_extensions": Self.officialFirefoxExtensions,
            ]
        }
    }

    public func installManifest(
        at manifestURL: URL,
        engine: Engine,
        hostBinaryPath: String,
        extraChromeOrigins: [String] = []
    ) throws {
        let dirURL = manifestURL.deletingLastPathComponent()
        if !fileManager.fileExists(atPath: dirURL.path) {
            try fileManager.createDirectory(at: dirURL, withIntermediateDirectories: true)
        }
        let manifest = buildManifestObject(
            for: engine,
            hostBinaryPath: hostBinaryPath,
            extraChromeOrigins: extraChromeOrigins
        )
        let data = try JSONSerialization.data(withJSONObject: manifest, options: [.prettyPrinted, .sortedKeys])
        try data.write(to: manifestURL, options: [.atomic])
    }

    @discardableResult
    public func installAllDetected(
        hostBinaryPath: String,
        extraChromeOrigins: [String] = [],
        customPaths: [String] = []
    ) throws -> Int {
        let statuses = inspectStatuses(hostBinaryPath: hostBinaryPath, customPaths: customPaths)
        var installedCount = 0
        for status in statuses where status.isBrowserInstalled {
            try installManifest(
                at: status.manifestURL,
                engine: status.browser.engine,
                hostBinaryPath: hostBinaryPath,
                extraChromeOrigins: extraChromeOrigins
            )
            installedCount += 1
        }
        return installedCount
    }

    public func removeManifest(at manifestURL: URL) throws {
        if fileManager.fileExists(atPath: manifestURL.path) {
            try fileManager.removeItem(at: manifestURL)
        }
    }
}
