"""Unit tests for VelocityBudgetTracker (anti-smurfing & rate limits) and strict_redis."""

from __future__ import annotations

import logging
from pathlib import Path
import time

import pytest

from src.models import DataClassification, ToolCallRequest
from src.proxy import GuardRailProxy

POLICY_PATH = Path(__file__).resolve().parent.parent / "config" / "policies.yaml"


def _silent_logger(name: str) -> logging.Logger:
    logger = logging.getLogger(name)
    logger.handlers.clear()
    logger.addHandler(logging.NullHandler())
    logger.propagate = False
    return logger


def test_anti_smurfing_blocks_split_transactions_exceeding_cumulative_budget() -> None:
    """3 x $200 refunds ($600) individually pass the $250 RBAC cap, but 3rd exceeds $500 budget."""
    proxy = GuardRailProxy(
        policy_path=POLICY_PATH,
        logger=_silent_logger("guardrail_x.test.vel.smurf"),
        allow_mock_dispatch=True,
    )

    r1 = proxy.handle_tool_call(
        ToolCallRequest(
            user_id="usr_s1",
            role="support_agent",
            tool_name="issue_refund",
            resource="order:1",
            data_classification=DataClassification.FINANCIAL,
            parameters={"order_id": "1", "amount_usd": 200.0},
        )
    )
    assert r1["status"] == "PENDING_APPROVAL"

    r2 = proxy.handle_tool_call(
        ToolCallRequest(
            user_id="usr_s1",
            role="support_agent",
            tool_name="issue_refund",
            resource="order:2",
            data_classification=DataClassification.FINANCIAL,
            parameters={"order_id": "2", "amount_usd": 200.0},
        )
    )
    assert r2["status"] == "PENDING_APPROVAL"

    # 3rd $200 refund brings cumulative spend to $600 > $500 window budget -> DENIED
    r3 = proxy.handle_tool_call(
        ToolCallRequest(
            user_id="usr_s1",
            role="support_agent",
            tool_name="issue_refund",
            resource="order:3",
            data_classification=DataClassification.FINANCIAL,
            parameters={"order_id": "3", "amount_usd": 200.0},
        )
    )
    assert r3["status"] == "DENIED"
    assert "Cumulative spend limit exceeded" in r3["reason"]


def test_rejected_hitl_ticket_releases_reserved_spend_but_keeps_call_count() -> None:
    """Rejecting a $200 refund ticket frees its $200 budget while preserving call velocity count."""
    proxy = GuardRailProxy(
        policy_path=POLICY_PATH,
        logger=_silent_logger("guardrail_x.test.vel.release"),
        allow_mock_dispatch=True,
    )

    r1 = proxy.handle_tool_call(
        ToolCallRequest(
            user_id="usr_s2",
            role="support_agent",
            tool_name="issue_refund",
            resource="order:11",
            data_classification=DataClassification.FINANCIAL,
            parameters={"order_id": "11", "amount_usd": 250.0},
        )
    )
    r2 = proxy.handle_tool_call(
        ToolCallRequest(
            user_id="usr_s2",
            role="support_agent",
            tool_name="issue_refund",
            resource="order:12",
            data_classification=DataClassification.FINANCIAL,
            parameters={"order_id": "12", "amount_usd": 250.0},
        )
    )
    assert r1["status"] == "PENDING_APPROVAL"
    assert r2["status"] == "PENDING_APPROVAL"

    # Rejecting r2 frees $250 of spend while retaining 2 calls in the window
    proxy.reject_ticket(ticket_id=r2["ticket_id"], reviewer_id="mgr_01", notes="Duplicate")
    usage = proxy.velocity_tracker.get_usage("support_agent:usr_s2")
    assert usage["cumulative_usd_in_window"] == 250.0
    assert usage["calls_in_window"] == 2

    # A new $200 refund now fits within the $500 window budget ($250 + $200 = $450)
    r3 = proxy.handle_tool_call(
        ToolCallRequest(
            user_id="usr_s2",
            role="support_agent",
            tool_name="issue_refund",
            resource="order:13",
            data_classification=DataClassification.FINANCIAL,
            parameters={"order_id": "13", "amount_usd": 200.0},
        )
    )
    assert r3["status"] == "PENDING_APPROVAL"


def test_velocity_rate_limit_blocks_runaway_loop_and_recovers_after_window(tmp_path: Path) -> None:
    policy_file = tmp_path / "short_vel_policies.yaml"
    policy_file.write_text(
        """
version: "1.0"
default_action: "DENY"
tool_risk_tiers:
  list_public_docs: 1
velocity_limits:
  enabled: true
  window_seconds: 1
  default_max_calls_per_window: 2
  role_limits:
    guest:
      max_calls_per_window: 2
      max_cumulative_usd_per_window: 0.0
policies:
  - rule_id: "guest_readonly"
    role: "guest"
    allowed_tools: ["list_public_docs"]
    data_classification: ["Public"]
    max_amount_usd: 0.0
    requires_hitl: false
    action: "ALLOW"
""",
        encoding="utf-8",
    )
    proxy = GuardRailProxy(
        policy_path=policy_file,
        logger=_silent_logger("guardrail_x.test.vel.rate"),
        allow_mock_dispatch=True,
    )

    for _ in range(2):
        resp = proxy.handle_tool_call(
            ToolCallRequest(
                user_id="usr_loop",
                role="guest",
                tool_name="list_public_docs",
                data_classification=DataClassification.PUBLIC,
            )
        )
        assert resp["status"] == "EXECUTED"

    # 3rd call inside 1s window -> DENIED
    blocked = proxy.handle_tool_call(
        ToolCallRequest(
            user_id="usr_loop",
            role="guest",
            tool_name="list_public_docs",
            data_classification=DataClassification.PUBLIC,
        )
    )
    assert blocked["status"] == "DENIED"
    assert "Velocity limit exceeded" in blocked["reason"]

    # After 1s sliding window expires -> allowed again
    time.sleep(1.05)
    recovered = proxy.handle_tool_call(
        ToolCallRequest(
            user_id="usr_loop",
            role="guest",
            tool_name="list_public_docs",
            data_classification=DataClassification.PUBLIC,
        )
    )
    assert recovered["status"] == "EXECUTED"


def test_strict_redis_raises_when_redis_unavailable() -> None:
    with pytest.raises(ConnectionError, match="strict_redis=True"):
        GuardRailProxy(
            policy_path=POLICY_PATH,
            redis_url=None,
            strict_redis=True,
        )

    with pytest.raises(ConnectionError, match="Failed to connect to Redis"):
        GuardRailProxy(
            policy_path=POLICY_PATH,
            redis_url="redis://127.0.0.1:1/0",
            strict_redis=True,
        )
