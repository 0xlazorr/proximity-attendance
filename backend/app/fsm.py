"""Explicit typed Finite State Machines for Proximity Attendance lifecycles.

Eliminates implicit boolean/string state handling across:
- HostSessionFSM (CONFIGURED -> WINDOW_OPEN <-> WINDOW_CLOSED -> FINALIZED -> SYNCED)
- StudentHandshakeFSM (IDLE -> SCANNING -> ... -> COMPLETED / FAILED_*)
- DeviceEnrollmentFSM (UNENROLLED -> ACTIVE -> REVOKED)
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Dict, FrozenSet, Generic, List, TypeVar


class InvalidFSMTransitionError(RuntimeError):
    """Raised on any attempt to execute an undeclared FSM transition."""


S = TypeVar("S", bound=Enum)


@dataclass(frozen=True)
class TransitionEvent(Generic[S]):
    from_state: S
    to_state: S
    reason: str


class BaseFSM(Generic[S]):
    _transitions: Dict[S, FrozenSet[S]] = {}

    def __init__(self, initial: S) -> None:
        self._state: S = initial
        self._history: List[TransitionEvent[S]] = []

    @property
    def state(self) -> S:
        return self._state

    @property
    def history(self) -> List[TransitionEvent[S]]:
        return list(self._history)

    def can_transition(self, target: S) -> bool:
        return target in self._transitions.get(self._state, frozenset())

    def transition(self, target: S, reason: str = "") -> S:
        if not self.can_transition(target):
            allowed = sorted(s.value for s in self._transitions.get(self._state, frozenset()))
            raise InvalidFSMTransitionError(
                f"Illegal transition {self._state.value} -> {target.value} (allowed: {allowed})"
            )
        prev = self._state
        self._state = target
        self._history.append(TransitionEvent(prev, target, reason))
        return target


class HostSessionState(str, Enum):
    CONFIGURED = "CONFIGURED"
    WINDOW_OPEN = "WINDOW_OPEN"
    WINDOW_CLOSED = "WINDOW_CLOSED"
    FINALIZED = "FINALIZED"
    SYNCED = "SYNCED"


class HostSessionFSM(BaseFSM[HostSessionState]):
    _transitions = {
        HostSessionState.CONFIGURED: frozenset({HostSessionState.WINDOW_OPEN, HostSessionState.FINALIZED}),
        HostSessionState.WINDOW_OPEN: frozenset({HostSessionState.WINDOW_CLOSED}),
        HostSessionState.WINDOW_CLOSED: frozenset({HostSessionState.WINDOW_OPEN, HostSessionState.FINALIZED}),
        HostSessionState.FINALIZED: frozenset({HostSessionState.SYNCED}),
        HostSessionState.SYNCED: frozenset(),
    }

    def __init__(self) -> None:
        super().__init__(HostSessionState.CONFIGURED)
        self.active_ping_index: int | None = None

    def open_window(self, ping_index: int) -> None:
        if ping_index < 0 or ping_index > 255:
            raise ValueError("ping_index must be 0..255")
        self.transition(HostSessionState.WINDOW_OPEN, f"open ping {ping_index}")
        self.active_ping_index = ping_index

    def close_window(self) -> None:
        self.transition(HostSessionState.WINDOW_CLOSED, f"close ping {self.active_ping_index}")
        self.active_ping_index = None

    def finalize(self) -> None:
        self.transition(HostSessionState.FINALIZED, "session finalized")
        self.active_ping_index = None

    def mark_synced(self) -> None:
        self.transition(HostSessionState.SYNCED, "batch uploaded to backend")


class StudentHandshakeState(str, Enum):
    IDLE = "IDLE"
    SCANNING = "SCANNING"
    CONNECTING = "CONNECTING"
    READING_CERT = "READING_CERT"
    SUBSCRIBING_RECEIPT = "SUBSCRIBING_RECEIPT"
    READING_CHALLENGE = "READING_CHALLENGE"
    SIGNING_CHECKIN = "SIGNING_CHECKIN"
    WRITING_CHECKIN = "WRITING_CHECKIN"
    AWAITING_RECEIPT = "AWAITING_RECEIPT"
    COMPLETED = "COMPLETED"
    FAILED_RETRYABLE = "FAILED_RETRYABLE"
    FAILED_TERMINAL = "FAILED_TERMINAL"


class StudentHandshakeFSM(BaseFSM[StudentHandshakeState]):
    _transitions = {
        StudentHandshakeState.IDLE: frozenset({StudentHandshakeState.SCANNING}),
        StudentHandshakeState.SCANNING: frozenset({
            StudentHandshakeState.CONNECTING,
            StudentHandshakeState.FAILED_RETRYABLE,
            StudentHandshakeState.FAILED_TERMINAL,
        }),
        StudentHandshakeState.CONNECTING: frozenset({
            StudentHandshakeState.READING_CERT,
            StudentHandshakeState.FAILED_RETRYABLE,
            StudentHandshakeState.FAILED_TERMINAL,
        }),
        StudentHandshakeState.READING_CERT: frozenset({
            StudentHandshakeState.SUBSCRIBING_RECEIPT,
            StudentHandshakeState.FAILED_RETRYABLE,
            StudentHandshakeState.FAILED_TERMINAL,
        }),
        StudentHandshakeState.SUBSCRIBING_RECEIPT: frozenset({
            StudentHandshakeState.READING_CHALLENGE,
            StudentHandshakeState.FAILED_RETRYABLE,
            StudentHandshakeState.FAILED_TERMINAL,
        }),
        StudentHandshakeState.READING_CHALLENGE: frozenset({
            StudentHandshakeState.SIGNING_CHECKIN,
            StudentHandshakeState.FAILED_RETRYABLE,
            StudentHandshakeState.FAILED_TERMINAL,
        }),
        StudentHandshakeState.SIGNING_CHECKIN: frozenset({
            StudentHandshakeState.WRITING_CHECKIN,
            StudentHandshakeState.FAILED_TERMINAL,
        }),
        StudentHandshakeState.WRITING_CHECKIN: frozenset({
            StudentHandshakeState.AWAITING_RECEIPT,
            StudentHandshakeState.FAILED_RETRYABLE,
            StudentHandshakeState.FAILED_TERMINAL,
        }),
        StudentHandshakeState.AWAITING_RECEIPT: frozenset({
            StudentHandshakeState.COMPLETED,
            StudentHandshakeState.FAILED_RETRYABLE,
            StudentHandshakeState.FAILED_TERMINAL,
        }),
        StudentHandshakeState.FAILED_RETRYABLE: frozenset({
            StudentHandshakeState.SCANNING,
            StudentHandshakeState.FAILED_TERMINAL,
            StudentHandshakeState.IDLE,
        }),
        StudentHandshakeState.FAILED_TERMINAL: frozenset({StudentHandshakeState.IDLE}),
        StudentHandshakeState.COMPLETED: frozenset({StudentHandshakeState.IDLE}),
    }

    def __init__(self, max_retries: int = 3) -> None:
        super().__init__(StudentHandshakeState.IDLE)
        self.max_retries = max_retries
        self.retry_count = 0

    def backoff_seconds(self) -> int:
        if self.retry_count <= 0:
            return 0
        return min(8, 2 ** self.retry_count)

    def fail_retryable(self, reason: str) -> StudentHandshakeState:
        self.retry_count += 1
        if self.retry_count > self.max_retries:
            return self.transition(StudentHandshakeState.FAILED_TERMINAL, f"retries exhausted: {reason}")
        return self.transition(StudentHandshakeState.FAILED_RETRYABLE, reason)

    def reset(self) -> None:
        self.transition(StudentHandshakeState.IDLE, "reset")
        self.retry_count = 0


class DeviceState(str, Enum):
    UNENROLLED = "UNENROLLED"
    ACTIVE = "ACTIVE"
    REVOKED = "REVOKED"


class DeviceEnrollmentFSM(BaseFSM[DeviceState]):
    _transitions = {
        DeviceState.UNENROLLED: frozenset({DeviceState.ACTIVE}),
        DeviceState.ACTIVE: frozenset({DeviceState.REVOKED}),
        DeviceState.REVOKED: frozenset(),
    }

    def __init__(self, initial: DeviceState = DeviceState.UNENROLLED) -> None:
        super().__init__(initial)
