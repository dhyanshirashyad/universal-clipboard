"""Explicit peer connection lifecycle state machine and jittered backoff calculation."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import random
import threading
import time


class PeerConnectionState(str, Enum):
    """Explicit lifecycle states for a paired remote peer (Section 7)."""

    DISCONNECTED = "disconnected"
    DISCOVERING = "discovering"
    CONNECTING = "connecting"
    AUTHENTICATING = "authenticating"
    CONNECTED = "connected"
    DEGRADED = "degraded"
    SYNC_PAUSED = "sync_paused"
    TEMPORARILY_DISCONNECTED = "temporarily_disconnected"
    RECONNECTING = "reconnecting"
    PEER_UNAVAILABLE = "peer_unavailable"
    AUTH_FAILED = "auth_failed"
    TRUST_REVOKED = "trust_revoked"
    SHUTTING_DOWN = "shutting_down"


_TERMINAL_STATES = frozenset({PeerConnectionState.TRUST_REVOKED, PeerConnectionState.SHUTTING_DOWN})


@dataclass(frozen=True, slots=True)
class PeerConnectionStatus:
    """Point-in-time snapshot of a peer's connection lifecycle."""

    device_id: str
    state: PeerConnectionState
    last_error: str = ""
    attempt_count: int = 0
    next_retry_monotonic: float | None = None
    last_transition_monotonic: float = 0.0


def compute_backoff_delay(
    attempt: int,
    *,
    initial_delay: float = 1.0,
    max_delay: float = 20.0,
    battery_saver: bool = False,
    rng: random.Random | None = None,
) -> float:
    """Bounded exponential backoff with +/-25% full jitter and Battery Saver scaling."""
    exp = min(max_delay, initial_delay * (2.0 ** max(0, min(attempt, 8))))
    if battery_saver:
        exp = min(max_delay * 2.0, exp * 2.0)
    rand = rng or random
    jitter = rand.uniform(0.75, 1.25)
    return max(0.25, round(exp * jitter, 3))


class PeerConnectionStateTracker:
    """Thread-safe explicit state machine preventing invalid transitions."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._states: dict[str, PeerConnectionStatus] = {}
        self._shutting_down = False

    def mark_shutting_down(self) -> None:
        now = time.monotonic()
        with self._lock:
            self._shutting_down = True
            for did, st in list(self._states.items()):
                if st.state != PeerConnectionState.TRUST_REVOKED:
                    self._states[did] = PeerConnectionStatus(
                        device_id=did,
                        state=PeerConnectionState.SHUTTING_DOWN,
                        last_transition_monotonic=now,
                    )

    def ensure_peer(self, device_id: str, initial_state: PeerConnectionState = PeerConnectionState.DISCONNECTED) -> None:
        now = time.monotonic()
        with self._lock:
            if device_id not in self._states:
                self._states[device_id] = PeerConnectionStatus(
                    device_id=device_id,
                    state=PeerConnectionState.SHUTTING_DOWN if self._shutting_down else initial_state,
                    last_transition_monotonic=now,
                )

    def transition(
        self,
        device_id: str,
        target: PeerConnectionState,
        *,
        error: str = "",
        attempt_count: int | None = None,
        next_retry_monotonic: float | None = None,
        force: bool = False,
    ) -> PeerConnectionStatus:
        """Transition `device_id` to `target`, guarding terminal states."""
        now = time.monotonic()
        with self._lock:
            current = self._states.get(device_id)
            if current is not None and not force:
                # Never leave TRUST_REVOKED unless explicitly re-paired (`force=True`).
                if current.state == PeerConnectionState.TRUST_REVOKED and target != PeerConnectionState.TRUST_REVOKED:
                    return current
                # Never jump back from SHUTTING_DOWN.
                if self._shutting_down and target != PeerConnectionState.SHUTTING_DOWN:
                    return current
                # Intentional temporary disconnect cannot silently flip to CONNECTING/RECONNECTING.
                if (
                    current.state == PeerConnectionState.TEMPORARILY_DISCONNECTED
                    and target in (PeerConnectionState.DISCOVERING, PeerConnectionState.CONNECTING, PeerConnectionState.RECONNECTING, PeerConnectionState.PEER_UNAVAILABLE)
                ):
                    return current

            next_attempts = current.attempt_count if (attempt_count is None and current is not None) else (attempt_count or 0)
            status = PeerConnectionStatus(
                device_id=device_id,
                state=target,
                last_error=error[:240],
                attempt_count=next_attempts,
                next_retry_monotonic=next_retry_monotonic,
                last_transition_monotonic=now,
            )
            self._states[device_id] = status
            return status

    def get(self, device_id: str) -> PeerConnectionStatus | None:
        with self._lock:
            return self._states.get(device_id)

    def snapshot_all(self) -> dict[str, PeerConnectionStatus]:
        with self._lock:
            return dict(self._states)
