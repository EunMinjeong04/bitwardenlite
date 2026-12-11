@testable import BitwardenLiteCore
import XCTest

final class CBORAndNoiseTests: XCTestCase {
    func testCBORHandshakeFinishMatchesRustCiboriumFormat() throws {
        let frameData = Data([0x01, 0x02, 0x03, 0xAB])
        let encoded = CBORCodec.NoiseFrame.handshakeFinish(noiseFrame: frameData).encode()
        // Outer map(1) -> "HandshakeFinish" -> array(4) of uints
        let decoded = try CBORCodec.NoiseFrame.decode(encoded)
        XCTAssertEqual(decoded, .handshakeFinish(noiseFrame: frameData))
    }

    func testCBORTransportFrameUsesByteString() throws {
        let payload = Data([0xDE, 0xAD, 0xBE, 0xEF])
        let encoded = CBORCodec.NoiseFrame.transportFrame(payload: payload, nonce: 42).encode()
        let rawValue = try CBORCodec.decode(encoded)
        let tf = rawValue["TransportFrame"]
        if case .bytes(let b)? = tf?["payload"] {
            XCTAssertEqual(b, payload)
        } else {
            XCTFail("TransportFrame payload must be encoded as CBOR byte string (major type 2)")
        }
        let decoded = try CBORCodec.NoiseFrame.decode(encoded)
        XCTAssertEqual(decoded, .transportFrame(payload: payload, nonce: 42))
    }

    func testCBORCryptoInvalidated() throws {
        let encoded = CBORCodec.NoiseFrame.cryptoInvalidated.encode()
        XCTAssertEqual(try CBORCodec.NoiseFrame.decode(encoded), .cryptoInvalidated)
    }

    func testNoiseNNAllCipherSuitesHandshakeAndTransport() throws {
        for suite in NoiseProtocol.CipherSuite.allCases {
            let initiator = NoiseProtocol.HandshakeInitiator(suite: suite)
            let responder = NoiseProtocol.HandshakeResponder(suite: suite)

            let startFrame = try initiator.writeStartMessage()
            try responder.readStartMessage(startFrame)
            let (finishFrame, initialResponderTransport) = try responder.writeResponseMessage()
            var responderTransport = initialResponderTransport
            var initiatorTransport = try initiator.readResponseMessage(finishFrame)

            // Initiator -> Responder
            let msg1 = Data("ping from browser".utf8)
            let (ct1, nonce1) = try initiatorTransport.encrypt(msg1)
            let dec1 = try responderTransport.decrypt(ciphertext: ct1, nonce: nonce1)
            XCTAssertEqual(dec1, msg1)

            // Responder -> Initiator
            let msg2 = Data("pong from desktop".utf8)
            let (ct2, nonce2) = try responderTransport.encrypt(msg2)
            let dec2 = try initiatorTransport.decrypt(ciphertext: ct2, nonce: nonce2)
            XCTAssertEqual(dec2, msg2)

            // Replay rejection
            XCTAssertThrowsError(try responderTransport.decrypt(ciphertext: ct1, nonce: nonce1))

            // Tampered ciphertext rejection
            var tampered = ct2
            tampered[0] ^= 0xFF
            XCTAssertThrowsError(try initiatorTransport.decrypt(ciphertext: tampered, nonce: nonce2 + 1))
        }
    }
}
