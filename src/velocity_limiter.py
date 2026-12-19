"""Sliding-window Velocity & Cumulative Spend Tracker (Anti-Smurfing Defense)."""

from __future__ import annotations

import json
import threading
import time
from typing import Any

from src.models import RoleVelocityLimit, VelocityPolicyConfig

try:
    import redis  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover
    redis = None


class VelocityBudgetTracker:
    """Enforces per-principal sliding-window call velocity and cumulative monetary budgets.

    Defends against split-transaction ("smurfing") attacks where an agent issues many
    calls individually below the single-call RBAC limit (e.g., 5 x $200 refunds to bypass
    a $250 per-call limit) as well as runaway tool-call loops.
    """

    REDIS_KEY_PREFIX = "guardrail_x:velocity:"
    MAX_WATCH_RETRIES = 5

    def __init__(
        self,
        redis_url: str | None = None,
        strict_redis: bool = False,
    ) -> None:
        self._lock = threading.Lock()
        self._memory_store: dict[str, list[dict[str, Any]]] = {}
        self._redis_client: Any = None
        self.backend: str = "memory"

        if strict_redis and not redis_url:
            raise ConnectionError("strict_redis=True requires a valid redis_url")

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

    @staticmethod
    def _prune(entries: list[dict[str, Any]], cutoff: float) -> list[dict[str, Any]]:
        return [e for e in entries if float(e.get("ts", 0.0)) >= cutoff]

    @staticmethod
    def _resolve_limit(role: str, policy: VelocityPolicyConfig) -> RoleVelocityLimit:
        if role in policy.role_limits:
            return policy.role_limits[role]
        return RoleVelocityLimit(
            max_calls_per_window=policy.default_max_calls_per_window,
            max_cumulative_usd_per_window=0.0,
        )

    def _evaluate_and_mutate(
        self,
        entries: list[dict[str, Any]],
        principal_key: str,
        role: str,
        amount_usd: float,
        ref_id: str,
        policy: VelocityPolicyConfig,
        now: float,
    ) -> tuple[bool, str, dict[str, Any], list[dict[str, Any]]]:
        cutoff = now - policy.window_seconds
        active = self._prune(entries, cutoff)
        limit = self._resolve_limit(role, policy)

        current_calls = len(active)
        current_spend = sum(float(e.get("amount", 0.0)) for e in active)

        stats = {
            "window_seconds": policy.window_seconds,
            "calls_in_window": current_calls,
            "max_calls_per_window": limit.max_calls_per_window,
            "cumulative_usd_in_window": round(current_spend, 2),
            "max_cumulative_usd_per_window": limit.max_cumulative_usd_per_window,
        }

        if current_calls + 1 > limit.max_calls_per_window:
            reason = (
                f"Velocity limit exceeded for '{principal_key}': "
                f"{current_calls}/{limit.max_calls_per_window} calls in "
                f"{policy.window_seconds}s window"
            )
            return False, reason, stats, active

        if amount_usd > 0.0 and (current_spend + amount_usd) > limit.max_cumulative_usd_per_window:
            projected = current_spend + amount_usd
            reason = (
                f"Cumulative spend limit exceeded (anti-smurfing): "
                f"${projected:.2f} exceeds ${limit.max_cumulative_usd_per_window:.2f} "
                f"window budget for role '{role}' (${current_spend:.2f} already committed)"
            )
            return False, reason, stats, active

        updated = list(active)
        updated.append({"ts": now, "amount": float(amount_usd), "ref_id": ref_id})
        stats["calls_in_window"] = len(updated)
        stats["cumulative_usd_in_window"] = round(current_spend + amount_usd, 2)
        return True, "Velocity and cumulative spend limits satisfied", stats, updated

    def check_and_record(
        self,
        principal_key: str,
        role: str,
        amount_usd: float,
        ref_id: str,
        policy: VelocityPolicyConfig,
    ) -> tuple[bool, str, dict[str, Any]]:
        """Atomically verify sliding-window rate & spend limits and record the event if allowed."""
        if not policy.enabled:
            return True, "Velocity limits disabled", {}

        now = time.time()

        if self._redis_client is not None:
            key = f"{self.REDIS_KEY_PREFIX}{principal_key}"
            watch_error_cls = getattr(redis, "WatchError", Exception)
            for _ in range(self.MAX_WATCH_RETRIES):
                pipe = self._redis_client.pipeline()
                try:
                    pipe.watch(key)
                    raw = pipe.get(key)
                    entries = json.loads(raw) if raw else []
                    ok, reason, stats, updated = self._evaluate_and_mutate(
                        entries=entries,
                        principal_key=principal_key,
                        role=role,
                        amount_usd=amount_usd,
                        ref_id=ref_id,
                        policy=policy,
                        now=now,
                    )
                    if not ok:
                        return False, reason, stats
                    pipe.multi()
                    pipe.setex(key, policy.window_seconds, json.dumps(updated))
                    pipe.execute()
                    return True, reason, stats
                except watch_error_cls:
                    continue
                finally:
                    pipe.reset()
            raise RuntimeError(
                f"Concurrent modification conflict updating velocity budget for '{principal_key}'"
            )

        with self._lock:
            entries = self._memory_store.get(principal_key, [])
            ok, reason, stats, updated = self._evaluate_and_mutate(
                entries=entries,
                principal_key=principal_key,
                role=role,
                amount_usd=amount_usd,
                ref_id=ref_id,
                policy=policy,
                now=now,
            )
            self._memory_store[principal_key] = updated
            return ok, reason, stats

    def release_spend(
        self,
        principal_key: str,
        ref_id: str,
        window_seconds: int = 3600,
    ) -> None:
        """Release reserved monetary spend for a rejected or failed HITL ticket.

        Keeps the call entry in the sliding window so rejected spam still counts against
        call-rate velocity limits.
        """
        now = time.time()
        cutoff = now - window_seconds

        if self._redis_client is not None:
            key = f"{self.REDIS_KEY_PREFIX}{principal_key}"
            watch_error_cls = getattr(redis, "WatchError", Exception)
            for _ in range(self.MAX_WATCH_RETRIES):
                pipe = self._redis_client.pipeline()
                try:
                    pipe.watch(key)
                    raw = pipe.get(key)
                    if not raw:
                        return
                    entries = self._prune(json.loads(raw), cutoff)
                    for entry in entries:
                        if entry.get("ref_id") == ref_id:
                            entry["amount"] = 0.0
                    pipe.multi()
                    pipe.setex(key, window_seconds, json.dumps(entries))
                    pipe.execute()
                    return
                except watch_error_cls:
                    continue
                finally:
                    pipe.reset()
            return

        with self._lock:
            entries = self._memory_store.get(principal_key)
            if not entries:
                return
            pruned = self._prune(entries, cutoff)
            for entry in pruned:
                if entry.get("ref_id") == ref_id:
                    entry["amount"] = 0.0
            self._memory_store[principal_key] = pruned

    def get_usage(self, principal_key: str, window_seconds: int = 3600) -> dict[str, Any]:
        """Return current sliding-window call count and cumulative USD spend for a principal."""
        cutoff = time.time() - window_seconds
        if self._redis_client is not None:
            raw = self._redis_client.get(f"{self.REDIS_KEY_PREFIX}{principal_key}")
            entries = self._prune(json.loads(raw), cutoff) if raw else []
        else:
            with self._lock:
                entries = self._prune(self._memory_store.get(principal_key, []), cutoff)
                self._memory_store[principal_key] = entries

        return {
            "calls_in_window": len(entries),
            "cumulative_usd_in_window": round(
                sum(float(e.get("amount", 0.0)) for e in entries), 2
            ),
        }
