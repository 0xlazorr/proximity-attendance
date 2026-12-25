import Foundation

/// Explicit typed Finite State Machine for iOS foreground and best-effort background BLE check-in.
public enum StudentHandshakeState: String, Equatable {
    case idle
    case scanning
    case connecting
    case readingCert
    case subscribingReceipt
    case readingChallenge
    case signingCheckIn
    case writingCheckIn
    case awaitingReceipt
    case completed
    case failedRetryable
    case failedTerminal
}

public final class StudentHandshakeFSM {
    public private(set) var state: StudentHandshakeState = .idle
    public private(set) var retryCount: Int = 0
    private let maxRetries: Int

    private static let transitions: [StudentHandshakeState: Set<StudentHandshakeState>] = [
        .idle: [.scanning],
        .scanning: [.connecting, .failedRetryable, .failedTerminal],
        .connecting: [.readingCert, .failedRetryable, .failedTerminal],
        .readingCert: [.subscribingReceipt, .failedRetryable, .failedTerminal],
        .subscribingReceipt: [.readingChallenge, .failedRetryable, .failedTerminal],
        .readingChallenge: [.signingCheckIn, .failedRetryable, .failedTerminal],
        .signingCheckIn: [.writingCheckIn, .failedTerminal],
        .writingCheckIn: [.awaitingReceipt, .failedRetryable, .failedTerminal],
        .awaitingReceipt: [.completed, .failedRetryable, .failedTerminal],
        .failedRetryable: [.scanning, .failedTerminal, .idle],
        .failedTerminal: [.idle],
        .completed: [.idle],
    ]

    public init(maxRetries: Int = 3) {
        self.maxRetries = maxRetries
    }

    public func transition(to next: StudentHandshakeState) throws {
        guard Self.transitions[state]?.contains(next) == true else {
            throw Att1Error.invalidStateTransition("\(state.rawValue) -> \(next.rawValue)")
        }
        state = next
    }

    public func failRetryable() throws -> TimeInterval {
        retryCount += 1
        if retryCount > maxRetries {
            try transition(to: .failedTerminal)
            return 0
        }
        try transition(to: .failedRetryable)
        return min(8.0, pow(2.0, Double(retryCount)))
    }

    public func reset() throws {
        try transition(to: .idle)
        retryCount = 0
    }
}
