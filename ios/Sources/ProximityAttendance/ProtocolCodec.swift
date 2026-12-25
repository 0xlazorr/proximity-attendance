import CryptoKit
import Foundation

public enum Att1Error: Error, Equatable {
    case invalidLength
    case invalidHeader
    case invalidSignatureLength
    case invalidPublicKey
    case invalidResultCode(UInt8)
    case invalidStateTransition(String)
}

public enum Att1Constants {
    public static let protoVersion: UInt8 = 0x01
    public static let msgCheckIn: UInt8 = 0x01
    public static let msgChallenge: UInt8 = 0x02
    public static let msgReceipt: UInt8 = 0x03
    public static let msgHostCert: UInt8 = 0x04

    public static let maxDerSigLen = 72
    public static let maxAttPayload = 180
    public static let nonceLen = 16
    public static let tagLen = 8
    public static let pubkeySec1Len = 65

    public static let serviceUUID = "7b9f4c10-6a8e-4e52-9b1c-8f2a4d6e0001"
    public static let charHostCertUUID = "7b9f4c10-6a8e-4e52-9b1c-8f2a4d6e0002"
    public static let charChallengeUUID = "7b9f4c10-6a8e-4e52-9b1c-8f2a4d6e0003"
    public static let charCheckInUUID = "7b9f4c10-6a8e-4e52-9b1c-8f2a4d6e0004"
    public static let charReceiptUUID = "7b9f4c10-6a8e-4e52-9b1c-8f2a4d6e0005"

    public static let domainHostCert = Data("ATT1-HOSTCERT".utf8)
    public static let domainChallenge = Data("ATT1-CHALLENGE".utf8)
    public static let domainCheckIn = Data("ATT1-CHECKIN".utf8)
    public static let domainReceipt = Data("ATT1-RECEIPT".utf8)
    public static let domainLog = Data("ATT1-LOG".utf8)
}

public enum ReceiptResult: UInt8, Equatable {
    case ok = 0
    case okDuplicate = 1
    case unknown = 2
    case expired = 3
    case badSig = 4
    case windowClosed = 5
    case busyRetry = 6
}

public struct HostCertMessage: Equatable {
    public let version: UInt8
    public let hostId: UInt32
    public let courseId: UInt32
    public let validFrom: UInt32
    public let validTo: UInt32
    public let hostPubkey: Data
    public let signature: Data
    public let raw: Data

    public var signedPayload: Data { Att1Constants.domainHostCert + raw.prefix(83) }
}

public struct ChallengeMessage: Equatable {
    public let version: UInt8
    public let sessionId: UInt32
    public let hostNonce: Data
    public let hostTime: UInt32
    public let pingIndex: UInt8
    public let signature: Data
    public let raw: Data

    public var signedPayload: Data { Att1Constants.domainChallenge + raw.prefix(27) }
}

public struct CheckInMessage: Equatable {
    public let version: UInt8
    public let sessionId: UInt32
    public let hostNonce: Data
    public let studentTag: Data
    public let deviceCounter: UInt32
    public let rssiMedian: Int8
    public let pingIndex: UInt8
    public let signature: Data
    public let raw: Data

    public var signedPayload: Data { Att1Constants.domainCheckIn + raw.prefix(36) }
}

public struct ReceiptMessage: Equatable {
    public let result: ReceiptResult
    public let sessionId: UInt32
    public let studentTag: Data
    public let pingIndex: UInt8
    public let hostTime: UInt32
    public let signature: Data
    public let raw: Data

    public var signedPayload: Data { Att1Constants.domainReceipt + raw.prefix(19) }
}

public enum ProtocolCodec {
    private static func rdBe32(_ b: [UInt8], _ off: Int) -> UInt32 {
        (UInt32(b[off]) << 24) | (UInt32(b[off + 1]) << 16) | (UInt32(b[off + 2]) << 8) | UInt32(b[off + 3])
    }

    private static func be32(_ v: UInt32) -> [UInt8] {
        [UInt8((v >> 24) & 0xFF), UInt8((v >> 16) & 0xFF), UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)]
    }

    private static func be16(_ v: UInt16) -> [UInt8] {
        [UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)]
    }

    public static func computeStudentTag(studentPubkeySec1: Data, sessionId: UInt32) throws -> Data {
        guard studentPubkeySec1.count == Att1Constants.pubkeySec1Len, studentPubkeySec1.first == 0x04 else {
            throw Att1Error.invalidPublicKey
        }
        var input = Data("TAG".utf8)
        input.append(studentPubkeySec1)
        input.append(contentsOf: be32(sessionId))
        let digest = SHA256.hash(data: input)
        return Data(digest.prefix(Att1Constants.tagLen))
    }

    public static func parseHostCert(_ raw: Data) throws -> HostCertMessage {
        let b = [UInt8](raw)
        guard b.count >= 84, b.count <= Att1Constants.maxAttPayload else { throw Att1Error.invalidLength }
        guard b[0] == Att1Constants.msgHostCert, b[1] == Att1Constants.protoVersion else { throw Att1Error.invalidHeader }
        let sigLen = Int(b[83])
        guard sigLen >= 1, sigLen <= Att1Constants.maxDerSigLen, b.count == 84 + sigLen else {
            throw Att1Error.invalidSignatureLength
        }
        guard b[18] == 0x04 else { throw Att1Error.invalidPublicKey }
        return HostCertMessage(
            version: b[1],
            hostId: rdBe32(b, 2),
            courseId: rdBe32(b, 6),
            validFrom: rdBe32(b, 10),
            validTo: rdBe32(b, 14),
            hostPubkey: Data(b[18..<83]),
            signature: Data(b[84..<b.count]),
            raw: raw
        )
    }

    public static func parseChallenge(_ raw: Data) throws -> ChallengeMessage {
        let b = [UInt8](raw)
        guard b.count >= 28, b.count <= 100 else { throw Att1Error.invalidLength }
        guard b[0] == Att1Constants.msgChallenge, b[1] == Att1Constants.protoVersion else { throw Att1Error.invalidHeader }
        let sigLen = Int(b[27])
        guard sigLen >= 1, sigLen <= Att1Constants.maxDerSigLen, b.count == 28 + sigLen else {
            throw Att1Error.invalidSignatureLength
        }
        return ChallengeMessage(
            version: b[1],
            sessionId: rdBe32(b, 2),
            hostNonce: Data(b[6..<22]),
            hostTime: rdBe32(b, 22),
            pingIndex: b[26],
            signature: Data(b[28..<b.count]),
            raw: raw
        )
    }

    public static func parseCheckIn(_ raw: Data) throws -> CheckInMessage {
        let b = [UInt8](raw)
        guard b.count >= 37, b.count <= 109 else { throw Att1Error.invalidLength }
        guard b[0] == Att1Constants.msgCheckIn, b[1] == Att1Constants.protoVersion else { throw Att1Error.invalidHeader }
        let sigLen = Int(b[36])
        guard sigLen >= 1, sigLen <= Att1Constants.maxDerSigLen, b.count == 37 + sigLen else {
            throw Att1Error.invalidSignatureLength
        }
        return CheckInMessage(
            version: b[1],
            sessionId: rdBe32(b, 2),
            hostNonce: Data(b[6..<22]),
            studentTag: Data(b[22..<30]),
            deviceCounter: rdBe32(b, 30),
            rssiMedian: Int8(bitPattern: b[34]),
            pingIndex: b[35],
            signature: Data(b[37..<b.count]),
            raw: raw
        )
    }

    public static func parseReceipt(_ raw: Data) throws -> ReceiptMessage {
        let b = [UInt8](raw)
        guard b.count >= 20, b.count <= 92 else { throw Att1Error.invalidLength }
        guard b[0] == Att1Constants.msgReceipt else { throw Att1Error.invalidHeader }
        guard let res = ReceiptResult(rawValue: b[1]) else { throw Att1Error.invalidResultCode(b[1]) }
        let sigLen = Int(b[19])
        guard sigLen >= 1, sigLen <= Att1Constants.maxDerSigLen, b.count == 20 + sigLen else {
            throw Att1Error.invalidSignatureLength
        }
        return ReceiptMessage(
            result: res,
            sessionId: rdBe32(b, 2),
            studentTag: Data(b[6..<14]),
            pingIndex: b[14],
            hostTime: rdBe32(b, 15),
            signature: Data(b[20..<b.count]),
            raw: raw
        )
    }

    public static func computeLogHash(
        prevHash: Data,
        seq: UInt32,
        hostTime: UInt32,
        flags: UInt16,
        effectiveRssi: Int8,
        rawCheckIn: Data
    ) -> Data {
        var input = Data()
        input.append(Att1Constants.domainLog)
        input.append(prevHash)
        input.append(contentsOf: be32(seq))
        input.append(contentsOf: be32(hostTime))
        input.append(contentsOf: be16(flags))
        input.append(UInt8(bitPattern: effectiveRssi))
        input.append(contentsOf: be16(UInt16(rawCheckIn.count)))
        input.append(rawCheckIn)
        return Data(SHA256.hash(data: input))
    }

    public static func verifyDer(sec1Pubkey: Data, payload: Data, derSignature: Data) -> Bool {
        guard sec1Pubkey.count == Att1Constants.pubkeySec1Len, sec1Pubkey.first == 0x04 else { return false }
        guard !derSignature.isEmpty, derSignature.count <= Att1Constants.maxDerSigLen else { return false }
        do {
            let pub = try P256.Signing.PublicKey(x963Representation: sec1Pubkey)
            let sig = try P256.Signing.ECDSASignature(derRepresentation: derSignature)
            return pub.isValidSignature(sig, for: payload)
        } catch {
            return false
        }
    }
}
