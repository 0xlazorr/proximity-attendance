import Foundation
import XCTest
@testable import ProximityAttendance

final class ProtocolVectorTests: XCTestCase {
    private func hex(_ s: String) -> Data {
        var bytes = [UInt8]()
        var idx = s.startIndex
        while idx < s.endIndex {
            let next = s.index(idx, offsetBy: 2)
            bytes.append(UInt8(s[idx..<next], radix: 16)!)
            idx = next
        }
        return Data(bytes)
    }

    func testGoldenSpecVectors() throws {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("spec/test-vectors.json")
        let data = try Data(contentsOf: url)
        let root = try JSONSerialization.jsonObject(with: data) as! [String: Any]
        let keys = root["keys"] as! [String: String]
        let session = root["session"] as! [String: Any]
        let sessionId = UInt32(session["session_id"] as! Int)

        let rootPub = hex(keys["root_pubkey_hex"]!)
        let hostPub = hex(keys["host_pubkey_hex"]!)
        let s1Pub = hex(keys["student1_pubkey_hex"]!)
        let tags = root["student_tags"] as! [String: String]

        XCTAssertEqual(try ProtocolCodec.computeStudentTag(studentPubkeySec1: s1Pub, sessionId: sessionId), hex(tags["student1_tag_hex"]!))

        let certRaw = hex((root["host_cert"] as! [String: Any])["wire_hex"] as! String)
        let cert = try ProtocolCodec.parseHostCert(certRaw)
        XCTAssertTrue(ProtocolCodec.verifyDer(sec1Pubkey: rootPub, payload: cert.signedPayload, derSignature: cert.signature))

        let handshakes = root["handshakes"] as! [[String: Any]]
        let chainRecs = (root["hash_chain"] as! [String: Any])["records"] as! [[String: Any]]
        var prevHash = Data(repeating: 0, count: 32)
        for (idx, hs) in handshakes.enumerated() {
            let ch = try ProtocolCodec.parseChallenge(hex(hs["challenge_hex"] as! String))
            XCTAssertTrue(ProtocolCodec.verifyDer(sec1Pubkey: hostPub, payload: ch.signedPayload, derSignature: ch.signature))

            let ci = try ProtocolCodec.parseCheckIn(hex(hs["checkin_hex"] as! String))
            let stuPub = hex(keys["\(hs["student"] as! String)_pubkey_hex"]!)
            XCTAssertTrue(ProtocolCodec.verifyDer(sec1Pubkey: stuPub, payload: ci.signedPayload, derSignature: ci.signature))

            let rc = try ProtocolCodec.parseReceipt(hex(hs["receipt_hex"] as! String))
            XCTAssertTrue(ProtocolCodec.verifyDer(sec1Pubkey: hostPub, payload: rc.signedPayload, derSignature: rc.signature))

            let recSpec = chainRecs[idx]
            let h = ProtocolCodec.computeLogHash(
                prevHash: prevHash,
                seq: UInt32(recSpec["seq"] as! Int),
                hostTime: UInt32(recSpec["host_time"] as! Int),
                flags: UInt16(recSpec["flags"] as! Int),
                effectiveRssi: Int8(recSpec["effective_rssi"] as! Int),
                rawCheckIn: ci.raw
            )
            XCTAssertEqual(h, hex(recSpec["record_hash_hex"] as! String))
            prevHash = h
        }
    }
}
