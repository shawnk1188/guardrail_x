"""Stateful Session Taint Tracker implementing Lethal Trifecta information-flow defense."""

from __future__ import annotations

from datetime import datetime, timezone
import threading
import time
from typing import Any, Callable

from src.models import (
    DataClassification,
    DecisionType,
    SessionTaintState,
    TaintPolicyConfig,
)

try:
    import redis  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover
    redis = None


class SessionTaintTracker:
    """Tracks per-session untrusted data ingestion and sensitive data exposure.

    Defends against the "Lethal Trifecta" of agent security:
      1. Untrusted external content ingested into the session context
      2. Private / sensitive data accessed within the same session
      3. Outbound communication or state-mutating tool invocation

    Unlike regex-only prompt-injection filters, taint tracking enforces deterministic
    information-flow boundaries even against paraphrased, encoded, or stealth injections.
    """

    REDIS_KEY_PREFIX = "guardrail_x:taint:session:"
    MAX_TRACKED_ITEMS = 100
    MAX_WATCH_RETRIES = 5

    def __init__(
        self,
        redis_url: str | None = None,
        session_ttl_seconds: int = 3600,
        strict_redis: bool = False,
    ) -> None:
        if session_ttl_seconds <= 0:
            raise ValueError("session_ttl_seconds must be positive")
        if strict_redis and not redis_url:
            raise ConnectionError("strict_redis=True requires a valid redis_url")
        self.session_ttl_seconds = session_ttl_seconds
        self._lock = threading.Lock()
        self._memory_store: dict[str, tuple[str, float]] = {}
        self._redis_client: Any = None
        self.backend: str = "memory"

        if redis_url:
            if redis is None:
                if strict_redis:
                    raise ConnectionError("redis package is not installed (strict_redis=True)")
            else:
                try:
                    client = redis.Redis.from_url(redis_url, decode_responses=True)
                    client.ping()
                    self._redis_client = client
                    self.backend = "redis"
                except Exception as exc:
                    if strict_redis:
                        raise ConnectionError(
                            f"Failed to connect to Redis at {redis_url!r} (strict_redis=True): {exc}"
                        ) from exc
                    self._redis_client = None
                    self.backend = "memory"

    def _get_unlocked(self, session_id: str) -> SessionTaintState:
        entry = self._memory_store.get(session_id)
        if entry is None:
            return SessionTaintState(session_id=session_id)
        raw, expires_at = entry
        if time.monotonic() >= expires_at:
            self._memory_store.pop(session_id, None)
            return SessionTaintState(session_id=session_id)
        return SessionTaintState.model_validate_json(raw)

    def _save_unlocked(self, state: SessionTaintState) -> None:
        expires_at = time.monotonic() + self.session_ttl_seconds
        self._memory_store[state.session_id] = (state.model_dump_json(), expires_at)

    def get_state(self, session_id: str) -> SessionTaintState:
        """Return the current taint state for a session (clean state if absent/expired)."""
        if self._redis_client is not None:
            raw = self._redis_client.get(f"{self.REDIS_KEY_PREFIX}{session_id}")
            if raw is None:
                return SessionTaintState(session_id=session_id)
            return SessionTaintState.model_validate_json(raw)

        with self._lock:
            return self._get_unlocked(session_id)

    def _update_atomic(
        self,
        session_id: str,
        mutator: Callable[[SessionTaintState], None],
    ) -> SessionTaintState:
        if self._redis_client is not None:
            key = f"{self.REDIS_KEY_PREFIX}{session_id}"
            watch_error_cls = getattr(redis, "WatchError", Exception)
            for _ in range(self.MAX_WATCH_RETRIES):
                pipe = self._redis_client.pipeline()
                try:
                    pipe.watch(key)
                    raw = pipe.get(key)
                    state = (
                        SessionTaintState.model_validate_json(raw)
                        if raw is not None
                        else SessionTaintState(session_id=session_id)
                    )
                    mutator(state)
                    state.updated_at = datetime.now(timezone.utc)
                    pipe.multi()
                    pipe.setex(key, self.session_ttl_seconds, state.model_dump_json())
                    pipe.execute()
                    return state
                except watch_error_cls:
                    continue
                finally:
                    pipe.reset()
            raise RuntimeError(
                f"Concurrent modification conflict updating taint state for session '{session_id}'"
            )

        with self._lock:
            state = self._get_unlocked(session_id)
            mutator(state)
            state.updated_at = datetime.now(timezone.utc)
            self._save_unlocked(state)
            return state

    def mark_untrusted(self, session_id: str, source: str) -> SessionTaintState:
        """Mark a session as having ingested untrusted external data from `source`."""

        def _apply(state: SessionTaintState) -> None:
            if source not in state.untrusted_sources:
                if len(state.untrusted_sources) < self.MAX_TRACKED_ITEMS:
                    state.untrusted_sources.append(source)

        return self._update_atomic(session_id, _apply)

    def record_data_access(
        self,
        session_id: str,
        classification: DataClassification,
        resource: str,
    ) -> SessionTaintState:
        """Record the data sensitivity and resource accessed during a session."""

        def _apply(state: SessionTaintState) -> None:
            state.max_sensitivity_accessed = DataClassification.max_sensitivity(
                state.max_sensitivity_accessed,
                classification,
            )
            if resource and resource not in state.accessed_resources:
                if len(state.accessed_resources) < self.MAX_TRACKED_ITEMS:
                    state.accessed_resources.append(resource)

        return self._update_atomic(session_id, _apply)

    def clear_session(self, session_id: str) -> None:
        """Reset taint state for a session (e.g., on explicit session boundary reset)."""
        if self._redis_client is not None:
            self._redis_client.delete(f"{self.REDIS_KEY_PREFIX}{session_id}")
        else:
            with self._lock:
                self._memory_store.pop(session_id, None)

    def evaluate_taint_action(
        self,
        session_id: str,
        tool_name: str,
        current_decision: DecisionType,
        taint_policy: TaintPolicyConfig,
    ) -> tuple[DecisionType | None, str | None, SessionTaintState]:
        """Evaluate whether session taint state requires denying or escalating a tool call.

        Returns `(override_decision, reason, state)`. `override_decision` is None if no
        taint-based override is triggered.
        """
        state = self.get_state(session_id)
        if current_decision == DecisionType.DENY or not state.is_tainted:
            return None, None, state

        # Lethal Trifecta: Untrusted input + Sensitive data access + Outbound exfiltration tool
        if (
            taint_policy.deny_on_lethal_trifecta
            and tool_name in taint_policy.exfiltration_tools
            and state.has_sensitive_data(taint_policy.sensitive_threshold)
        ):
            reason = (
                f"Lethal Trifecta blocked: session '{session_id}' ingested untrusted data "
                f"({state.untrusted_sources}) and accessed "
                f"'{state.max_sensitivity_accessed.value}' data; external communication via "
                f"'{tool_name}' is denied"
            )
            return DecisionType.DENY, reason, state

        # Tainted Mutation Escalation: Untrusted input + Tier 1/2 mutating tool -> escalate to HITL
        if (
            taint_policy.escalate_tainted_mutations_to_hitl
            and current_decision == DecisionType.ALLOW
            and tool_name in taint_policy.mutating_tools
        ):
            reason = (
                f"Tainted session escalation: session '{session_id}' ingested untrusted data "
                f"({state.untrusted_sources}); state-mutating tool '{tool_name}' escalated to HITL"
            )
            return DecisionType.HITL, reason, state

        return None, None, state
