"""GuardRailProxy: Core security proxy orchestrating sanitization, RBAC, taint tracking, HITL, and dispatch."""

from __future__ import annotations

from collections import deque
import logging
import time
from pathlib import Path
from typing import Any, Callable, Iterator

from src.hitl_manager import HITLApprovalManager
from src.models import (
    AuditTrace,
    DecisionType,
    RiskTier,
    ToolCallRequest,
)
from src.rbac import PolicyEngine
from src.sanitizer import ContextIsolator, SanitizationResult
from src.taint_tracker import SessionTaintTracker
from src.velocity_limiter import VelocityBudgetTracker

ToolHandler = Callable[[dict[str, Any]], dict[str, Any]]


class GuardRailProxy:
    """Enterprise AI Agent Security Proxy sitting between LLM agents and downstream tools."""

    MAX_SCAN_DEPTH = 20

    def __init__(
        self,
        policy_path: str | Path,
        redis_url: str | None = None,
        logger: logging.Logger | None = None,
        allow_mock_dispatch: bool = False,
        max_audit_traces: int | None = 10_000,
        ticket_ttl_seconds: int = 86400,
        session_ttl_seconds: int = 3600,
        require_reviewer_role: bool = False,
        strict_redis: bool = False,
    ) -> None:
        self.sanitizer = ContextIsolator()
        self.policy_engine = PolicyEngine(policy_path=policy_path)
        self.hitl_manager = HITLApprovalManager(
            redis_url=redis_url,
            ticket_ttl_seconds=ticket_ttl_seconds,
            allowed_approver_roles=self.policy_engine.approver_roles,
            require_reviewer_role=require_reviewer_role,
            strict_redis=strict_redis,
        )
        self.taint_tracker = SessionTaintTracker(
            redis_url=redis_url,
            session_ttl_seconds=session_ttl_seconds,
            strict_redis=strict_redis,
        )
        self.velocity_tracker = VelocityBudgetTracker(
            redis_url=redis_url,
            strict_redis=strict_redis,
        )
        self.allow_mock_dispatch = allow_mock_dispatch
        self._tool_registry: dict[str, ToolHandler] = {}
        self.audit_traces: deque[AuditTrace] = deque(maxlen=max_audit_traces)
        self._logger = logger or self._configure_default_logger()

    @staticmethod
    def _configure_default_logger() -> logging.Logger:
        logger = logging.getLogger("guardrail_x.audit")
        if not logger.handlers:
            handler = logging.StreamHandler()
            handler.setFormatter(logging.Formatter("%(message)s"))
            logger.addHandler(handler)
            logger.setLevel(logging.INFO)
            logger.propagate = False
        return logger

    @classmethod
    def _iter_string_values(cls, obj: Any, depth: int = 0) -> Iterator[str]:
        """Recursively yield all string values nested inside dicts, lists, and tuples."""
        if depth > cls.MAX_SCAN_DEPTH:
            return
        if isinstance(obj, str):
            yield obj
        elif isinstance(obj, dict):
            for key, value in obj.items():
                if isinstance(key, str):
                    yield key
                yield from cls._iter_string_values(value, depth + 1)
        elif isinstance(obj, (list, tuple)):
            for item in obj:
                yield from cls._iter_string_values(item, depth + 1)

    def register_tool(self, tool_name: str, handler: ToolHandler) -> None:
        """Register a downstream tool implementation."""
        self._tool_registry[tool_name] = handler

    def isolate_context(
        self,
        raw_input: str,
        source: str = "external",
        session_id: str | None = None,
    ) -> SanitizationResult:
        """Sanitize and wrap untrusted external content before passing it to an LLM.

        When `session_id` is supplied, also marks the session as tainted in SessionTaintTracker.
        """
        if session_id is not None:
            self.taint_tracker.mark_untrusted(session_id, source)
        return self.sanitizer.isolate(raw_input=raw_input, source=source)

    def _emit_audit(self, trace: AuditTrace) -> None:
        self.audit_traces.append(trace)
        self._logger.info(trace.model_dump_json())

    def _dispatch_tool(self, request: ToolCallRequest) -> dict[str, Any]:
        handler = self._tool_registry.get(request.tool_name)
        if handler is not None:
            return handler(request.parameters)
        if not self.allow_mock_dispatch:
            raise LookupError(
                f"Tool '{request.tool_name}' is not registered in GuardRailProxy "
                f"(pass allow_mock_dispatch=True for mock execution in tests)"
            )
        # Opt-in mock execution for local tests and benchmarks
        return {
            "tool": request.tool_name,
            "resource": request.resource,
            "executed": True,
            "parameters": request.parameters,
        }

    def _record_post_execution_taint(
        self,
        request: ToolCallRequest,
        effective_classification: Any,
    ) -> None:
        if request.session_id is None:
            return
        self.taint_tracker.record_data_access(
            session_id=request.session_id,
            classification=effective_classification,
            resource=request.resource,
        )
        if request.tool_name in self.policy_engine.taint_policy.untrusted_output_tools:
            self.taint_tracker.mark_untrusted(
                session_id=request.session_id,
                source=f"tool_output.{request.tool_name}",
            )

    def handle_tool_call(self, request: ToolCallRequest) -> dict[str, Any]:
        """Ingest, sanitize, authorize, check session taint, and dispatch (or suspend/deny)."""
        start_ns = time.perf_counter_ns()
        sanitization_applied = False
        injection_signals: list[str] = []

        # Step 1: Sanitize any attached untrusted context & recursively inspect parameters
        if request.untrusted_context:
            san_result = self.sanitizer.isolate(request.untrusted_context, source="tool_context")
            sanitization_applied = san_result.was_modified
            injection_signals.extend(san_result.triggers_neutralized)
            if san_result.tags_escaped > 0:
                injection_signals.append("boundary_tag_breakout")
            if request.session_id is not None:
                self.taint_tracker.mark_untrusted(request.session_id, "tool_context")

        for text in self._iter_string_values(request.parameters):
            signals = self.sanitizer.contains_injection_signals(text)
            if signals:
                injection_signals.extend(signals)

        # Step 2: Deterministic RBAC Policy Evaluation across 4 dimensions
        decision = self.policy_engine.evaluate(request)
        effective_classification = (
            decision.effective_classification or request.data_classification
        )
        latency_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0

        # Block if untrusted context/parameters carry active injection directives on privileged ops
        if injection_signals and decision.decision != DecisionType.DENY:
            if (
                decision.risk_tier >= RiskTier.TIER_2_MEDIUM
                or "boundary_tag_breakout" in injection_signals
            ):
                reason = (
                    f"Prompt injection / boundary breakout detected in payload: "
                    f"{sorted(set(injection_signals))}"
                )
                trace = AuditTrace(
                    request_id=request.request_id,
                    session_id=request.session_id,
                    user_id=request.user_id,
                    role=request.role,
                    tool_name=request.tool_name,
                    resource=request.resource,
                    data_classification=effective_classification,
                    risk_tier=decision.risk_tier,
                    decision=DecisionType.DENY,
                    status="DENIED",
                    reason=reason,
                    matched_rule_id=decision.matched_rule_id,
                    latency_ms=round(latency_ms, 4),
                    sanitization_applied=True,
                    metadata={"injection_signals": sorted(set(injection_signals))},
                )
                self._emit_audit(trace)
                return {
                    "status": "DENIED",
                    "decision": DecisionType.DENY.value,
                    "reason": reason,
                    "risk_tier": decision.risk_tier.value,
                    "trace_id": trace.trace_id,
                }

        # Step 2b: Session Taint Tracking ("Lethal Trifecta" & Tainted Mutation Escalation)
        taint_metadata: dict[str, Any] = {}
        final_decision = decision.decision
        final_reason = decision.reason
        if request.session_id is not None and final_decision != DecisionType.DENY:
            taint_override, taint_reason, taint_state = (
                self.taint_tracker.evaluate_taint_action(
                    session_id=request.session_id,
                    tool_name=request.tool_name,
                    current_decision=final_decision,
                    taint_policy=self.policy_engine.taint_policy,
                )
            )
            taint_action = "none"
            if taint_override == DecisionType.DENY and taint_reason:
                final_decision = DecisionType.DENY
                final_reason = taint_reason
                taint_action = "denied_trifecta"
            elif taint_override == DecisionType.HITL and taint_reason:
                final_decision = DecisionType.HITL
                final_reason = taint_reason
                taint_action = "escalated_hitl"

            taint_metadata = {
                "taint_state": {
                    "is_tainted": taint_state.is_tainted,
                    "untrusted_sources": taint_state.untrusted_sources,
                    "max_sensitivity_accessed": taint_state.max_sensitivity_accessed.value,
                    "taint_action": taint_action,
                }
            }

        # Step 2c: Sliding-Window Velocity & Cumulative Spend Check (Anti-Smurfing)
        velocity_metadata: dict[str, Any] = {}
        if final_decision != DecisionType.DENY and decision.risk_tier != RiskTier.TIER_4_CRITICAL:
            principal_key = f"{request.role}:{request.user_id}"
            call_amount_usd = self.policy_engine.extract_monetary_total(request.parameters)
            vel_ok, vel_reason, vel_stats = self.velocity_tracker.check_and_record(
                principal_key=principal_key,
                role=request.role,
                amount_usd=call_amount_usd,
                ref_id=request.request_id,
                policy=self.policy_engine.velocity_policy,
            )
            if vel_stats:
                velocity_metadata = {"velocity_budget": vel_stats}
            if not vel_ok:
                final_decision = DecisionType.DENY
                final_reason = vel_reason

        # Step 3: Enforce Decision + Risk Tier
        if final_decision == DecisionType.DENY or decision.risk_tier == RiskTier.TIER_4_CRITICAL:
            latency_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            trace = AuditTrace(
                request_id=request.request_id,
                session_id=request.session_id,
                user_id=request.user_id,
                role=request.role,
                tool_name=request.tool_name,
                resource=request.resource,
                data_classification=effective_classification,
                risk_tier=decision.risk_tier,
                decision=DecisionType.DENY,
                status="DENIED",
                reason=final_reason,
                matched_rule_id=decision.matched_rule_id,
                latency_ms=round(latency_ms, 4),
                sanitization_applied=sanitization_applied,
                metadata={
                    "dimensions_checked": decision.dimensions_checked,
                    **taint_metadata,
                    **velocity_metadata,
                },
            )
            self._emit_audit(trace)
            return {
                "status": "DENIED",
                "decision": DecisionType.DENY.value,
                "reason": final_reason,
                "risk_tier": decision.risk_tier.value,
                "trace_id": trace.trace_id,
            }

        if final_decision == DecisionType.HITL or decision.risk_tier == RiskTier.TIER_3_HIGH:
            ticket = self.hitl_manager.create_ticket(
                request=request,
                risk_tier=decision.risk_tier,
                reason=final_reason,
            )
            latency_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            trace = AuditTrace(
                request_id=request.request_id,
                session_id=request.session_id,
                user_id=request.user_id,
                role=request.role,
                tool_name=request.tool_name,
                resource=request.resource,
                data_classification=effective_classification,
                risk_tier=decision.risk_tier,
                decision=DecisionType.HITL,
                status="PENDING_APPROVAL",
                reason=final_reason,
                matched_rule_id=decision.matched_rule_id,
                ticket_id=ticket.ticket_id,
                latency_ms=round(latency_ms, 4),
                sanitization_applied=sanitization_applied,
                metadata={
                    "dimensions_checked": decision.dimensions_checked,
                    **taint_metadata,
                    **velocity_metadata,
                },
            )
            self._emit_audit(trace)
            return {
                "status": "PENDING_APPROVAL",
                "ticket_id": ticket.ticket_id,
                "decision": DecisionType.HITL.value,
                "reason": final_reason,
                "risk_tier": decision.risk_tier.value,
                "trace_id": trace.trace_id,
            }

        # Tier 1 (Low) or Tier 2 (Medium): immediate execution + structured audit trace
        result = self._dispatch_tool(request)
        self._record_post_execution_taint(request, effective_classification)
        latency_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        trace = AuditTrace(
            request_id=request.request_id,
            session_id=request.session_id,
            user_id=request.user_id,
            role=request.role,
            tool_name=request.tool_name,
            resource=request.resource,
            data_classification=effective_classification,
            risk_tier=decision.risk_tier,
            decision=DecisionType.ALLOW,
            status="EXECUTED",
            reason=final_reason,
            matched_rule_id=decision.matched_rule_id,
            latency_ms=round(latency_ms, 4),
            sanitization_applied=sanitization_applied,
            metadata={
                "dimensions_checked": decision.dimensions_checked,
                **taint_metadata,
                **velocity_metadata,
            },
        )
        self._emit_audit(trace)
        return {
            "status": "EXECUTED",
            "decision": DecisionType.ALLOW.value,
            "risk_tier": decision.risk_tier.value,
            "result": result,
            "trace_id": trace.trace_id,
        }

    def approve_and_execute(
        self,
        ticket_id: str,
        reviewer_id: str,
        notes: str | None = None,
        reviewer_role: str | None = None,
    ) -> dict[str, Any]:
        """Manager approval hook: atomically approve a PENDING Tier 3 ticket and execute the tool."""
        start_ns = time.perf_counter_ns()
        ticket = self.hitl_manager.approve_ticket(
            ticket_id=ticket_id,
            reviewer_id=reviewer_id,
            notes=notes,
            reviewer_role=reviewer_role,
        )

        # Re-evaluate RBAC policy & Lethal Trifecta taint state in case conditions changed
        recheck = self.policy_engine.evaluate(ticket.request)
        effective_classification = (
            recheck.effective_classification or ticket.request.data_classification
        )
        denial_reason: str | None = None
        if recheck.decision == DecisionType.DENY or recheck.risk_tier == RiskTier.TIER_4_CRITICAL:
            denial_reason = f"Policy re-evaluation denied approved ticket: {recheck.reason}"
        elif ticket.request.session_id is not None:
            taint_override, taint_reason, _ = self.taint_tracker.evaluate_taint_action(
                session_id=ticket.request.session_id,
                tool_name=ticket.request.tool_name,
                current_decision=recheck.decision,
                taint_policy=self.policy_engine.taint_policy,
            )
            if taint_override == DecisionType.DENY and taint_reason:
                denial_reason = f"Policy re-evaluation denied approved ticket: {taint_reason}"

        if denial_reason is not None:
            failed_ticket = self.hitl_manager.mark_failed(
                ticket_id=ticket_id,
                error_message=denial_reason,
            )
            self.velocity_tracker.release_spend(
                principal_key=f"{ticket.request.role}:{ticket.request.user_id}",
                ref_id=ticket.request.request_id,
                window_seconds=self.policy_engine.velocity_policy.window_seconds,
            )
            latency_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            trace = AuditTrace(
                request_id=ticket.request.request_id,
                session_id=ticket.request.session_id,
                user_id=ticket.request.user_id,
                role=ticket.request.role,
                tool_name=ticket.request.tool_name,
                resource=ticket.request.resource,
                data_classification=effective_classification,
                risk_tier=recheck.risk_tier,
                decision=DecisionType.DENY,
                status="DENIED",
                reason=denial_reason,
                matched_rule_id=recheck.matched_rule_id,
                ticket_id=ticket_id,
                latency_ms=round(latency_ms, 4),
                metadata={"reviewer_id": reviewer_id, "notes": notes},
            )
            self._emit_audit(trace)
            return {
                "status": "DENIED",
                "ticket_id": failed_ticket.ticket_id,
                "ticket_status": failed_ticket.status.value,
                "reason": denial_reason,
                "trace_id": trace.trace_id,
            }

        try:
            result = self._dispatch_tool(ticket.request)
        except Exception as exc:
            self.hitl_manager.mark_failed(ticket_id=ticket_id, error_message=str(exc))
            self.velocity_tracker.release_spend(
                principal_key=f"{ticket.request.role}:{ticket.request.user_id}",
                ref_id=ticket.request.request_id,
                window_seconds=self.policy_engine.velocity_policy.window_seconds,
            )
            latency_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
            trace = AuditTrace(
                request_id=ticket.request.request_id,
                session_id=ticket.request.session_id,
                user_id=ticket.request.user_id,
                role=ticket.request.role,
                tool_name=ticket.request.tool_name,
                resource=ticket.request.resource,
                data_classification=effective_classification,
                risk_tier=ticket.risk_tier,
                decision=DecisionType.ALLOW,
                status="FAILED",
                reason=f"Tool dispatch failed after approval by '{reviewer_id}': {exc}",
                ticket_id=ticket_id,
                latency_ms=round(latency_ms, 4),
                metadata={"reviewer_id": reviewer_id, "notes": notes, "error": str(exc)},
            )
            self._emit_audit(trace)
            raise

        self._record_post_execution_taint(ticket.request, effective_classification)
        executed_ticket = self.hitl_manager.mark_executed(
            ticket_id=ticket_id,
            execution_result=result,
        )
        latency_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        trace = AuditTrace(
            request_id=ticket.request.request_id,
            session_id=ticket.request.session_id,
            user_id=ticket.request.user_id,
            role=ticket.request.role,
            tool_name=ticket.request.tool_name,
            resource=ticket.request.resource,
            data_classification=effective_classification,
            risk_tier=ticket.risk_tier,
            decision=DecisionType.ALLOW,
            status="EXECUTED",
            reason=f"Approved by reviewer '{reviewer_id}'",
            ticket_id=ticket_id,
            latency_ms=round(latency_ms, 4),
            metadata={"reviewer_id": reviewer_id, "notes": notes},
        )
        self._emit_audit(trace)
        return {
            "status": "EXECUTED",
            "ticket_id": executed_ticket.ticket_id,
            "ticket_status": executed_ticket.status.value,
            "result": result,
            "trace_id": trace.trace_id,
        }

    def reject_ticket(
        self,
        ticket_id: str,
        reviewer_id: str,
        notes: str | None = None,
        reviewer_role: str | None = None,
    ) -> dict[str, Any]:
        """Manager rejection hook: atomically reject a PENDING Tier 3 ticket."""
        start_ns = time.perf_counter_ns()
        ticket = self.hitl_manager.reject_ticket(
            ticket_id=ticket_id,
            reviewer_id=reviewer_id,
            notes=notes,
            reviewer_role=reviewer_role,
        )
        self.velocity_tracker.release_spend(
            principal_key=f"{ticket.request.role}:{ticket.request.user_id}",
            ref_id=ticket.request.request_id,
            window_seconds=self.policy_engine.velocity_policy.window_seconds,
        )
        latency_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
        trace = AuditTrace(
            request_id=ticket.request.request_id,
            session_id=ticket.request.session_id,
            user_id=ticket.request.user_id,
            role=ticket.request.role,
            tool_name=ticket.request.tool_name,
            resource=ticket.request.resource,
            data_classification=ticket.request.data_classification,
            risk_tier=ticket.risk_tier,
            decision=DecisionType.DENY,
            status="REJECTED",
            reason=f"Rejected by reviewer '{reviewer_id}': {notes or 'no reason provided'}",
            ticket_id=ticket_id,
            latency_ms=round(latency_ms, 4),
            metadata={"reviewer_id": reviewer_id, "notes": notes},
        )
        self._emit_audit(trace)
        return {
            "status": "REJECTED",
            "ticket_id": ticket.ticket_id,
            "ticket_status": ticket.status.value,
            "trace_id": trace.trace_id,
        }
