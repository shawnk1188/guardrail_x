"""Stateful Human-in-the-Loop (HITL) Approval Manager with Redis + in-memory fallback."""

from __future__ import annotations

from datetime import datetime, timezone
import threading
import time
from typing import Any, Callable

from src.models import HITLStatus, HITLTicket, RiskTier, ToolCallRequest

try:
    import redis  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover
    redis = None


class HITLApprovalManager:
    """Manages 4-tier risk classification and stateful HITL approval tickets."""

    REDIS_KEY_PREFIX = "guardrail_x:hitl:ticket:"
    MAX_WATCH_RETRIES = 5

    def __init__(
        self,
        redis_url: str | None = None,
        ticket_ttl_seconds: int = 86400,
        allowed_approver_roles: set[str] | None = None,
        require_reviewer_role: bool = False,
        strict_redis: bool = False,
    ) -> None:
        if ticket_ttl_seconds <= 0:
            raise ValueError("ticket_ttl_seconds must be positive")
        if strict_redis and not redis_url:
            raise ConnectionError("strict_redis=True requires a valid redis_url")
        self.ticket_ttl_seconds = ticket_ttl_seconds
        self.allowed_approver_roles: set[str] = set(allowed_approver_roles or set())
        self.require_reviewer_role = require_reviewer_role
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
                    # Graceful fallback to in-memory store for local dev / tests
                    self._redis_client = None
                    self.backend = "memory"

    def _validate_reviewer(
        self,
        reviewer_id: str,
        reviewer_role: str | None = None,
    ) -> str:
        cleaned_id = reviewer_id.strip() if isinstance(reviewer_id, str) else ""
        if not cleaned_id:
            raise ValueError("reviewer_id must not be empty")

        if self.require_reviewer_role and not reviewer_role:
            raise PermissionError("reviewer_role is required to review HITL tickets")

        if reviewer_role is not None and self.allowed_approver_roles:
            if reviewer_role not in self.allowed_approver_roles:
                raise PermissionError(
                    f"Reviewer role '{reviewer_role}' is not authorized to review HITL tickets"
                )
        return cleaned_id

    def _save_ticket_unlocked(self, ticket: HITLTicket) -> None:
        payload = ticket.model_dump_json()
        expires_at = time.monotonic() + self.ticket_ttl_seconds
        self._memory_store[ticket.ticket_id] = (payload, expires_at)

    def _get_ticket_unlocked(self, ticket_id: str) -> HITLTicket | None:
        entry = self._memory_store.get(ticket_id)
        if entry is None:
            return None
        raw, expires_at = entry
        if time.monotonic() >= expires_at:
            self._memory_store.pop(ticket_id, None)
            return None
        return HITLTicket.model_validate_json(raw)

    def _save_ticket(self, ticket: HITLTicket) -> None:
        payload = ticket.model_dump_json()
        if self._redis_client is not None:
            self._redis_client.setex(
                f"{self.REDIS_KEY_PREFIX}{ticket.ticket_id}",
                self.ticket_ttl_seconds,
                payload,
            )
        else:
            with self._lock:
                self._save_ticket_unlocked(ticket)

    def get_ticket(self, ticket_id: str) -> HITLTicket | None:
        """Retrieve a non-expired ticket by ID from Redis or the in-memory store."""
        if self._redis_client is not None:
            raw = self._redis_client.get(f"{self.REDIS_KEY_PREFIX}{ticket_id}")
            if raw is None:
                return None
            return HITLTicket.model_validate_json(raw)

        with self._lock:
            return self._get_ticket_unlocked(ticket_id)

    def _update_ticket_atomic(
        self,
        ticket_id: str,
        mutator: Callable[[HITLTicket], None],
    ) -> HITLTicket:
        """Atomically read, validate/mutate, and persist a ticket (lock in memory, WATCH in Redis)."""
        if self._redis_client is not None:
            key = f"{self.REDIS_KEY_PREFIX}{ticket_id}"
            watch_error_cls = getattr(redis, "WatchError", Exception)
            for _ in range(self.MAX_WATCH_RETRIES):
                pipe = self._redis_client.pipeline()
                try:
                    pipe.watch(key)
                    raw = pipe.get(key)
                    if raw is None:
                        raise KeyError(f"HITL ticket not found: {ticket_id}")
                    ticket = HITLTicket.model_validate_json(raw)
                    mutator(ticket)
                    pipe.multi()
                    pipe.setex(key, self.ticket_ttl_seconds, ticket.model_dump_json())
                    pipe.execute()
                    return ticket
                except watch_error_cls:
                    continue
                finally:
                    pipe.reset()
            raise RuntimeError(
                f"Concurrent modification conflict while updating HITL ticket '{ticket_id}'"
            )

        with self._lock:
            ticket = self._get_ticket_unlocked(ticket_id)
            if ticket is None:
                raise KeyError(f"HITL ticket not found: {ticket_id}")
            mutator(ticket)
            self._save_ticket_unlocked(ticket)
            return ticket

    def create_ticket(
        self,
        request: ToolCallRequest,
        risk_tier: RiskTier = RiskTier.TIER_3_HIGH,
        reason: str = "High-risk operation requires human approval",
    ) -> HITLTicket:
        """Suspend a Tier 3 operation by creating a PENDING approval ticket."""
        ticket = HITLTicket(
            request=request,
            risk_tier=risk_tier,
            status=HITLStatus.PENDING,
            reason=reason,
        )
        self._save_ticket(ticket)
        return ticket

    def approve_ticket(
        self,
        ticket_id: str,
        reviewer_id: str,
        notes: str | None = None,
        reviewer_role: str | None = None,
    ) -> HITLTicket:
        """Atomically transition a PENDING ticket to APPROVED with separation of duties."""
        cleaned_reviewer_id = self._validate_reviewer(reviewer_id, reviewer_role=reviewer_role)

        def _apply(ticket: HITLTicket) -> None:
            if ticket.status != HITLStatus.PENDING:
                raise ValueError(
                    f"Cannot approve ticket '{ticket_id}' in state '{ticket.status.value}'"
                )
            if cleaned_reviewer_id == ticket.request.user_id:
                raise PermissionError(
                    f"Self-approval is forbidden: reviewer '{cleaned_reviewer_id}' "
                    f"cannot approve their own request '{ticket.request.request_id}'"
                )
            ticket.status = HITLStatus.APPROVED
            ticket.reviewer_id = cleaned_reviewer_id
            ticket.reviewer_notes = notes
            ticket.updated_at = datetime.now(timezone.utc)

        return self._update_ticket_atomic(ticket_id, _apply)

    def reject_ticket(
        self,
        ticket_id: str,
        reviewer_id: str,
        notes: str | None = None,
        reviewer_role: str | None = None,
    ) -> HITLTicket:
        """Atomically transition a PENDING ticket to REJECTED."""
        cleaned_reviewer_id = self._validate_reviewer(reviewer_id, reviewer_role=reviewer_role)

        def _apply(ticket: HITLTicket) -> None:
            if ticket.status != HITLStatus.PENDING:
                raise ValueError(
                    f"Cannot reject ticket '{ticket_id}' in state '{ticket.status.value}'"
                )
            ticket.status = HITLStatus.REJECTED
            ticket.reviewer_id = cleaned_reviewer_id
            ticket.reviewer_notes = notes
            ticket.updated_at = datetime.now(timezone.utc)

        return self._update_ticket_atomic(ticket_id, _apply)

    def mark_executed(
        self,
        ticket_id: str,
        execution_result: dict[str, Any],
    ) -> HITLTicket:
        """Atomically transition an APPROVED ticket to EXECUTED and record its result."""

        def _apply(ticket: HITLTicket) -> None:
            if ticket.status != HITLStatus.APPROVED:
                raise ValueError(
                    f"Cannot execute ticket '{ticket_id}' in state '{ticket.status.value}'"
                )
            ticket.status = HITLStatus.EXECUTED
            ticket.execution_result = execution_result
            ticket.updated_at = datetime.now(timezone.utc)

        return self._update_ticket_atomic(ticket_id, _apply)

    def mark_failed(
        self,
        ticket_id: str,
        error_message: str,
    ) -> HITLTicket:
        """Atomically transition an APPROVED ticket to FAILED if downstream dispatch raises."""

        def _apply(ticket: HITLTicket) -> None:
            if ticket.status != HITLStatus.APPROVED:
                raise ValueError(
                    f"Cannot mark ticket '{ticket_id}' failed from state '{ticket.status.value}'"
                )
            ticket.status = HITLStatus.FAILED
            ticket.execution_error = error_message
            ticket.updated_at = datetime.now(timezone.utc)

        return self._update_ticket_atomic(ticket_id, _apply)

    def list_pending_tickets(self) -> list[HITLTicket]:
        """List all currently non-expired PENDING tickets."""
        tickets: list[HITLTicket] = []
        if self._redis_client is not None:
            for key in self._redis_client.scan_iter(f"{self.REDIS_KEY_PREFIX}*"):
                raw = self._redis_client.get(key)
                if raw:
                    t = HITLTicket.model_validate_json(raw)
                    if t.status == HITLStatus.PENDING:
                        tickets.append(t)
        else:
            now = time.monotonic()
            with self._lock:
                expired_ids: list[str] = []
                for tid, (raw, expires_at) in self._memory_store.items():
                    if now >= expires_at:
                        expired_ids.append(tid)
                        continue
                    t = HITLTicket.model_validate_json(raw)
                    if t.status == HITLStatus.PENDING:
                        tickets.append(t)
                for tid in expired_ids:
                    self._memory_store.pop(tid, None)
        return tickets
