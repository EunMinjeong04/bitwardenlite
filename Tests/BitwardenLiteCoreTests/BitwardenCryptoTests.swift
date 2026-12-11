@testable import BitwardenLiteCore
import XCTest

final class BitwardenCryptoTests: XCTestCase {
    func testOfficialPbkdf2MasterKeyVector() throws {
        // From bitwarden/sdk-internal crates/bitwarden-crypto/src/keys/kdf.rs test_master_key_derive_pbkdf2
        let masterKey = try BitwardenCrypto.deriveMasterKey(
            password: "67t9b5g67$%Dh89n",
            email: "test_key",
            kdf: .pbkdf2(iterations: 10000)
        )
        let expected: [UInt8] = [
            31, 79, 104, 226, 150, 71, 177, 90, 194, 80, 172, 209, 17, 129, 132, 81,
            138, 167, 69, 167, 254, 149, 2, 27, 39, 197, 64, 42, 22, 195, 86, 75,
        ]
        XCTAssertEqual([UInt8](masterKey), expected)
    }

    func testOfficialArgon2idMasterKeyVector() throws {
        // From bitwarden/sdk-internal crates/bitwarden-crypto/src/keys/kdf.rs test_master_key_derive_argon2
        let masterKey = try BitwardenCrypto.deriveMasterKey(
            password: "67t9b5g67$%Dh89n",
            email: "test_key",
            kdf: .argon2id(iterations: 4, memoryMiB: 32, parallelism: 2)
        )
        let expected: [UInt8] = [
            207, 240, 225, 177, 162, 19, 163, 76, 98, 106, 179, 175, 224, 9, 17, 240,
            20, 147, 237, 47, 246, 150, 141, 184, 62, 225, 131, 242, 51, 53, 225, 242,
        ]
        XCTAssertEqual([UInt8](masterKey), expected)
    }

    func testOfficialHkdfExpandStretchVector() throws {
        // From bitwarden/sdk-internal crates/bitwarden-crypto/src/keys/utils.rs test_stretch_kdf_key
        let masterKey = Data([
            31, 79, 104, 226, 150, 71, 177, 90, 194, 80, 172, 209, 17, 129, 132, 81,
            138, 167, 69, 167, 254, 149, 2, 27, 39, 197, 64, 42, 22, 195, 86, 75,
        ])
        let (encKey, macKey) = try BitwardenCrypto.stretchMasterKey(masterKey)
        let expectedEnc: [UInt8] = [
            111, 31, 178, 45, 238, 152, 37, 114, 143, 215, 124, 83, 135, 173, 195, 23,
            142, 134, 120, 249, 61, 132, 163, 182, 113, 197, 189, 204, 188, 21, 237, 96,
        ]
        let expectedMac: [UInt8] = [
            221, 127, 206, 234, 101, 27, 202, 38, 86, 52, 34, 28, 78, 28, 185, 16,
            48, 61, 127, 166, 209, 247, 194, 87, 232, 26, 48, 85, 193, 249, 179, 155,
        ]
        XCTAssertEqual([UInt8](encKey), expectedEnc)
        XCTAssertEqual([UInt8](macKey), expectedMac)
    }

    func testOfficialDecryptLegacyType0UserKeyVector() throws {
        // From bitwarden/sdk-internal crates/bitwarden-crypto/src/keys/master_key.rs test_decrypt_user_key_aes_cbc256_b64
        let masterKey = try BitwardenCrypto.deriveMasterKey(
            password: "asdfasdfasdf",
            email: "legacy@bitwarden.com",
            kdf: .pbkdf2(iterations: 600_000)
        )
        let encString = "0.8UClLa8IPE1iZT7chy5wzQ==|6PVfHnVk5S3XqEtQemnM5yb4JodxmPkkWzmDRdfyHtjORmvxqlLX40tBJZ+CKxQWmS8tpEB5w39rbgHg/gqs0haGdZG4cPbywsgGzxZ7uNI="
        let userKey = try BitwardenCrypto.decryptUserKey(masterKey: masterKey, encryptedUserKey: encString)
        let expectedEnc: [UInt8] = [
            12, 95, 151, 203, 37, 4, 236, 67, 137, 97, 90, 58, 6, 127, 242, 28,
            209, 168, 125, 29, 118, 24, 213, 44, 117, 202, 2, 115, 132, 165, 125, 148,
        ]
        let expectedMac: [UInt8] = [
            186, 215, 234, 137, 24, 169, 227, 29, 218, 57, 180, 237, 73, 91, 189, 51,
            253, 26, 17, 52, 226, 4, 134, 75, 194, 208, 178, 133, 128, 224, 140, 167,
        ]
        XCTAssertEqual(userKey.count, 64)
        XCTAssertEqual([UInt8](userKey.prefix(32)), expectedEnc)
        XCTAssertEqual([UInt8](userKey.suffix(32)), expectedMac)
    }

    func testEncStringType2RoundTripAndTamperDetection() throws {
        let key64 = BitwardenCrypto.randomBytes(count: 64)
        let plaintext = Data("hello bitwarden".utf8)
        let encrypted = try BitwardenCrypto.encryptAes256CbcHmac(plaintext: plaintext, key64: key64)
        XCTAssertEqual(encrypted.type, 2)

        let decrypted = try BitwardenCrypto.decryptAes256CbcHmac(encStringString: encrypted.serialized, key64: key64)
        XCTAssertEqual(decrypted, plaintext)

        // Flip a MAC byte and verify rejection
        var tamperedMac = encrypted.mac!
        tamperedMac[0] ^= 0xFF
        let tampered = BitwardenCrypto.EncString(type: 2, iv: encrypted.iv, ciphertext: encrypted.ciphertext, mac: tamperedMac)
        XCTAssertThrowsError(try BitwardenCrypto.decryptAes256CbcHmac(encStringString: tampered.serialized, key64: key64))
    }

    func testBlake2sVector() {
        // RFC 7693 BLAKE2s("")
        let digest = Blake2.blake2s(Data(), outputLength: 32)
        let hex = digest.map { String(format: "%02x", $0) }.joined()
        XCTAssertEqual(hex, "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9")
    }
}
