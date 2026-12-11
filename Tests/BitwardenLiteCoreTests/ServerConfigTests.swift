@testable import BitwardenLiteCore
import XCTest

final class ServerConfigTests: XCTestCase {
    func testSelfHostedNormalization() throws {
        let cfg = try ServerConfig.selfHosted(baseURL: "vault.myhost.dev/")
        XCTAssertEqual(cfg.baseURL, "https://vault.myhost.dev")
        XCTAssertEqual(cfg.identityURL, "https://vault.myhost.dev/identity")
        XCTAssertEqual(cfg.apiURL, "https://vault.myhost.dev/api")
    }

    func testCustomEndpoints() throws {
        let cfg = try ServerConfig.custom(
            identityURL: "https://id.example.org/",
            apiURL: "https://api.example.org/"
        )
        XCTAssertEqual(cfg.identityURL, "https://id.example.org")
        XCTAssertEqual(cfg.apiURL, "https://api.example.org")
    }

    func testJWTUserIdExtraction() throws {
        let header = BitwardenAuthClient.base64URLEncode(Data("{\"alg\":\"RS256\"}".utf8))
        let payload = BitwardenAuthClient.base64URLEncode(Data("{\"sub\":\"AABBCCDD-1122-3344-5566-778899AABBCC\"}".utf8))
        let jwt = "\(header).\(payload).sig"
        let userId = try BitwardenAuthClient.extractUserIdFromJWT(jwt)
        XCTAssertEqual(userId, "aabbccdd-1122-3344-5566-778899aabbcc")
    }

    func testPreloginParsingBothCasings() throws {
        let camel = Data("{\"kdf\":1,\"kdfIterations\":3,\"kdfMemory\":64,\"kdfParallelism\":4}".utf8)
        XCTAssertEqual(
            try BitwardenAuthClient.parsePreloginResponse(camel),
            .argon2id(iterations: 3, memoryMiB: 64, parallelism: 4)
        )

        let pascal = Data("{\"Kdf\":0,\"KdfIterations\":600000}".utf8)
        XCTAssertEqual(
            try BitwardenAuthClient.parsePreloginResponse(pascal),
            .pbkdf2(iterations: 600_000)
        )
    }

    func testBrowserManifestGeneration() throws {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: tmp) }

        let chromeDir = tmp.appendingPathComponent("Google/Chrome", isDirectory: true)
        let firefoxDir = tmp.appendingPathComponent("Firefox", isDirectory: true)
        try FileManager.default.createDirectory(at: chromeDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: firefoxDir, withIntermediateDirectories: true)

        let manager = BrowserManifestManager(appSupportBaseURL: tmp)
        let hostPath = "/Applications/BitwardenLite.app/Contents/MacOS/bitwarden-lite-host"
        let count = try manager.installAllDetected(hostBinaryPath: hostPath)
        XCTAssertEqual(count, 2)

        let chromeManifest = tmp.appendingPathComponent("Google/Chrome/NativeMessagingHosts/com.8bit.bitwarden.json")
        let mozillaManifest = tmp.appendingPathComponent("Mozilla/NativeMessagingHosts/com.8bit.bitwarden.json")
        XCTAssertTrue(FileManager.default.fileExists(atPath: chromeManifest.path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: mozillaManifest.path))

        let chromeJson = try JSONSerialization.jsonObject(with: Data(contentsOf: chromeManifest)) as? [String: Any]
        XCTAssertEqual(chromeJson?["path"] as? String, hostPath)
        XCTAssertNotNil(chromeJson?["allowed_origins"])

        let mozillaJson = try JSONSerialization.jsonObject(with: Data(contentsOf: mozillaManifest)) as? [String: Any]
        XCTAssertEqual(mozillaJson?["allowed_extensions"] as? [String], ["{446900e4-71c2-419f-a6a7-df9c091e268b}"])
    }
}
