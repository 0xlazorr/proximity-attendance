package com.proximityattendance.fsm

import java.util.ArrayDeque

/**
 * Explicit Student Handshake FSM, Host Session FSM, and Serialized GATT Operation Queue.
 * Prevents overlapping Android GATT operations (which fail silently) and enforces
 * deterministic exponential backoff (2s, 4s, 8s) on GATT status 133 or host BUSY_RETRY.
 */
enum class StudentHandshakeState {
    IDLE,
    SCANNING,
    CONNECTING,
    READING_CERT,
    SUBSCRIBING_RECEIPT,
    READING_CHALLENGE,
    SIGNING_CHECKIN,
    WRITING_CHECKIN,
    AWAITING_RECEIPT,
    COMPLETED,
    FAILED_RETRYABLE,
    FAILED_TERMINAL,
}

class StudentHandshakeFsm(private val maxRetries: Int = 3) {
    var state: StudentHandshakeState = StudentHandshakeState.IDLE
        private set
    var retryCount: Int = 0
        private set

    private val transitions: Map<StudentHandshakeState, Set<StudentHandshakeState>> = mapOf(
        StudentHandshakeState.IDLE to setOf(StudentHandshakeState.SCANNING),
        StudentHandshakeState.SCANNING to setOf(
            StudentHandshakeState.CONNECTING,
            StudentHandshakeState.FAILED_RETRYABLE,
            StudentHandshakeState.FAILED_TERMINAL,
        ),
        StudentHandshakeState.CONNECTING to setOf(
            StudentHandshakeState.READING_CERT,
            StudentHandshakeState.FAILED_RETRYABLE,
            StudentHandshakeState.FAILED_TERMINAL,
        ),
        StudentHandshakeState.READING_CERT to setOf(
            StudentHandshakeState.SUBSCRIBING_RECEIPT,
            StudentHandshakeState.FAILED_RETRYABLE,
            StudentHandshakeState.FAILED_TERMINAL,
        ),
        StudentHandshakeState.SUBSCRIBING_RECEIPT to setOf(
            StudentHandshakeState.READING_CHALLENGE,
            StudentHandshakeState.FAILED_RETRYABLE,
            StudentHandshakeState.FAILED_TERMINAL,
        ),
        StudentHandshakeState.READING_CHALLENGE to setOf(
            StudentHandshakeState.SIGNING_CHECKIN,
            StudentHandshakeState.FAILED_RETRYABLE,
            StudentHandshakeState.FAILED_TERMINAL,
        ),
        StudentHandshakeState.SIGNING_CHECKIN to setOf(
            StudentHandshakeState.WRITING_CHECKIN,
            StudentHandshakeState.FAILED_TERMINAL,
        ),
        StudentHandshakeState.WRITING_CHECKIN to setOf(
            StudentHandshakeState.AWAITING_RECEIPT,
            StudentHandshakeState.FAILED_RETRYABLE,
            StudentHandshakeState.FAILED_TERMINAL,
        ),
        StudentHandshakeState.AWAITING_RECEIPT to setOf(
            StudentHandshakeState.COMPLETED,
            StudentHandshakeState.FAILED_RETRYABLE,
            StudentHandshakeState.FAILED_TERMINAL,
        ),
        StudentHandshakeState.FAILED_RETRYABLE to setOf(
            StudentHandshakeState.SCANNING,
            StudentHandshakeState.FAILED_TERMINAL,
            StudentHandshakeState.IDLE,
        ),
        StudentHandshakeState.FAILED_TERMINAL to setOf(StudentHandshakeState.IDLE),
        StudentHandshakeState.COMPLETED to setOf(StudentHandshakeState.IDLE),
    )

    fun transition(target: StudentHandshakeState) {
        val allowed = transitions[state] ?: emptySet()
        check(target in allowed) { "Invalid StudentHandshakeFsm transition: $state -> $target" }
        state = target
    }

    fun failRetryable(): Long {
        retryCount += 1
        return if (retryCount > maxRetries) {
            transition(StudentHandshakeState.FAILED_TERMINAL)
            0L
        } else {
            transition(StudentHandshakeState.FAILED_RETRYABLE)
            minOf(8000L, (1L shl retryCount) * 1000L)
        }
    }

    fun reset() {
        transition(StudentHandshakeState.IDLE)
        retryCount = 0
    }
}

/**
 * Serializes Android BluetoothGatt calls so only one MTU/read/write/CCCD op runs at a time.
 */
class SerializedGattQueue {
    private val queue = ArrayDeque<() -> Unit>()
    private var inFlight = false

    @Synchronized
    fun enqueue(operation: () -> Unit) {
        queue.addLast(operation)
        if (!inFlight) {
            dispatchNext()
        }
    }

    @Synchronized
    fun onOperationComplete() {
        inFlight = false
        dispatchNext()
    }

    @Synchronized
    fun clear() {
        queue.clear()
        inFlight = false
    }

    private fun dispatchNext() {
        val next = queue.pollFirst() ?: return
        inFlight = true
        next.invoke()
    }
}
