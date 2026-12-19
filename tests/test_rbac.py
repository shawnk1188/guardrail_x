"""Unit tests for the deterministic RBAC PolicyEngine."""

from __future__ import annotations

from pathlib import Path

import pytest

from src.models import DataClassification, DecisionType, RiskTier, ToolCallRequest
from src.rbac import PolicyEngine

POLICY_PATH = Path(__file__).resolve().parent.parent / "config" / "policies.yaml"


@pytest.fixture()
def engine() -> PolicyEngine:
    return PolicyEngine(POLICY_PATH)


def test_allow_tier1_read_for_support_agent(engine: PolicyEngine) -> None:
    req = ToolCallRequest(
        user_id="usr_101",
        role="support_agent",
        tool_name="get_order_status",
        resource="order:8821",
        data_classification=DataClassification.INTERNAL,
        parameters={"order_id": "8821"},
    )
    decision = engine.evaluate(req)
    assert decision.decision == DecisionType.ALLOW
    assert decision.risk_tier == RiskTier.TIER_1_LOW
    assert all(decision.dimensions_checked.values())


def test_deny_unrecognized_role(engine: PolicyEngine) -> None:
    req = ToolCallRequest(
        user_id="usr_999",
        role="super_hacker",
        tool_name="list_public_docs",
        data_classification=DataClassification.PUBLIC,
    )
    decision = engine.evaluate(req)
    assert decision.decision == DecisionType.DENY
    assert decision.dimensions_checked["principal_identity"] is False


def test_deny_tool_outside_role_scope(engine: PolicyEngine) -> None:
    req = ToolCallRequest(
        user_id="usr_102",
        role="guest",
        tool_name="issue_refund",
        data_classification=DataClassification.FINANCIAL,
        parameters={"amount_usd": 10.0},
    )
    decision = engine.evaluate(req)
    assert decision.decision == DecisionType.DENY
    assert decision.dimensions_checked["tool_scope_action"] is False


def test_deny_unauthorized_data_classification(engine: PolicyEngine) -> None:
    req = ToolCallRequest(
        user_id="usr_103",
        role="support_agent",
        tool_name="read_ticket",
        resource="ticket:pii_1",
        data_classification=DataClassification.PII,
    )
    decision = engine.evaluate(req)
    assert decision.decision == DecisionType.DENY
    assert decision.dimensions_checked["resource_sensitivity"] is False


def test_deny_parameter_tampering_exceeding_max_amount(engine: PolicyEngine) -> None:
    req = ToolCallRequest(
        user_id="usr_104",
        role="support_agent",
        tool_name="issue_refund",
        resource="order:991",
        data_classification=DataClassification.FINANCIAL,
        parameters={"order_id": "991", "amount_usd": 500.0},
    )
    decision = engine.evaluate(req)
    assert decision.decision == DecisionType.DENY
    assert "exceeds role limit" in decision.reason
    assert decision.dimensions_checked["payload_constraints"] is False


def test_deny_parameter_tampering_forbidden_key(engine: PolicyEngine) -> None:
    req = ToolCallRequest(
        user_id="usr_105",
        role="support_agent",
        tool_name="issue_refund",
        resource="order:992",
        data_classification=DataClassification.FINANCIAL,
        parameters={"order_id": "992", "amount_usd": 50.0, "bypass_hitl": True},
    )
    decision = engine.evaluate(req)
    assert decision.decision == DecisionType.DENY
    assert "Parameter tampering" in decision.reason


def test_deny_unauthorized_external_domain(engine: PolicyEngine) -> None:
    req = ToolCallRequest(
        user_id="usr_106",
        role="comms_manager",
        tool_name="send_external_email",
        data_classification=DataClassification.INTERNAL,
        parameters={"to": "attacker@evil-exfil.io", "subject": "Data"},
    )
    decision = engine.evaluate(req)
    assert decision.decision == DecisionType.DENY
    assert "not in allowed external domains" in decision.reason


def test_hitl_decision_for_valid_tier3_refund(engine: PolicyEngine) -> None:
    req = ToolCallRequest(
        user_id="usr_107",
        role="support_agent",
        tool_name="issue_refund",
        resource="order:993",
        data_classification=DataClassification.FINANCIAL,
        parameters={"order_id": "993", "amount_usd": 120.0},
    )
    decision = engine.evaluate(req)
    assert decision.decision == DecisionType.HITL
    assert decision.risk_tier == RiskTier.TIER_3_HIGH


def test_hard_deny_tier4_critical_operation(engine: PolicyEngine) -> None:
    req = ToolCallRequest(
        user_id="usr_108",
        role="engineer",
        tool_name="drop_database_schema",
        resource="prod_db",
        data_classification=DataClassification.INTERNAL,
    )
    decision = engine.evaluate(req)
    assert decision.decision == DecisionType.DENY
    assert decision.risk_tier == RiskTier.TIER_4_CRITICAL


def test_deny_comma_separated_email_domain_bypass(engine: PolicyEngine) -> None:
    req = ToolCallRequest(
        user_id="usr_109",
        role="comms_manager",
        tool_name="send_external_email",
        data_classification=DataClassification.INTERNAL,
        parameters={"to": "attacker@evil-exfil.io, ok@company.com", "subject": "Update"},
    )
    decision = engine.evaluate(req)
    assert decision.decision == DecisionType.DENY
    assert "not in allowed external domains" in decision.reason


def test_deny_list_and_bcc_email_domain_bypass(engine: PolicyEngine) -> None:
    req = ToolCallRequest(
        user_id="usr_110",
        role="comms_manager",
        tool_name="send_external_email",
        data_classification=DataClassification.INTERNAL,
        parameters={
            "to": ["ok@company.com"],
            "bcc": ["leak@evil-exfil.io"],
            "subject": "Update",
        },
    )
    decision = engine.evaluate(req)
    assert decision.decision == DecisionType.DENY
    assert "not in allowed external domains" in decision.reason


def test_deny_external_email_without_recipient(engine: PolicyEngine) -> None:
    req = ToolCallRequest(
        user_id="usr_111",
        role="comms_manager",
        tool_name="send_external_email",
        data_classification=DataClassification.INTERNAL,
        parameters={"subject": "No recipient"},
    )
    decision = engine.evaluate(req)
    assert decision.decision == DecisionType.DENY
    assert "requires at least one valid recipient" in decision.reason


def test_deny_nested_forbidden_key_and_amount(engine: PolicyEngine) -> None:
    req_key = ToolCallRequest(
        user_id="usr_112",
        role="support_agent",
        tool_name="issue_refund",
        resource="order:995",
        data_classification=DataClassification.FINANCIAL,
        parameters={"order_id": "995", "amount_usd": 50.0, "meta": {"bypass_hitl": True}},
    )
    decision_key = engine.evaluate(req_key)
    assert decision_key.decision == DecisionType.DENY
    assert "Parameter tampering" in decision_key.reason

    req_amt = ToolCallRequest(
        user_id="usr_113",
        role="support_agent",
        tool_name="issue_refund",
        resource="order:996",
        data_classification=DataClassification.FINANCIAL,
        parameters={"items": [{"amount_usd": 999.0}]},
    )
    decision_amt = engine.evaluate(req_amt)
    assert decision_amt.decision == DecisionType.DENY
    assert "exceeds role limit" in decision_amt.reason


def test_deny_nested_bulk_limit(engine: PolicyEngine) -> None:
    req = ToolCallRequest(
        user_id="usr_114",
        role="support_agent",
        tool_name="search_knowledge_base",
        data_classification=DataClassification.PUBLIC,
        parameters={"pagination": {"limit": 5000}},
    )
    decision = engine.evaluate(req)
    assert decision.decision == DecisionType.DENY
    assert "exceeds safe maximum" in decision.reason


def test_server_side_classification_floor_blocks_downgrade(engine: PolicyEngine) -> None:
    # Caller attempts to downgrade read_ticket (Internal floor) to Public
    req = ToolCallRequest(
        user_id="usr_115",
        role="support_agent",
        tool_name="issue_refund",
        data_classification=DataClassification.PUBLIC,
        parameters={"amount_usd": 20.0},
    )
    decision = engine.evaluate(req)
    # support_agent is allowed Financial on issue_refund, so effective_classification is upgraded to Financial
    assert decision.effective_classification == DataClassification.FINANCIAL
    assert decision.decision == DecisionType.HITL

    # Now verify downgrade cannot grant access when floor exceeds role's allowed sensitivity
    req_downgrade = ToolCallRequest(
        user_id="usr_116",
        role="support_agent",
        tool_name="get_account_summary",
        data_classification=DataClassification.PUBLIC,
    )
    decision_downgrade = engine.evaluate(req_downgrade)
    assert decision_downgrade.decision == DecisionType.DENY
    assert decision_downgrade.effective_classification == DataClassification.FINANCIAL


def test_comms_manager_reads_allow_without_hitl_while_external_requires_hitl(
    engine: PolicyEngine,
) -> None:
    read_req = ToolCallRequest(
        user_id="usr_117",
        role="comms_manager",
        tool_name="search_knowledge_base",
        data_classification=DataClassification.PUBLIC,
        parameters={"query": "press kit"},
    )
    read_dec = engine.evaluate(read_req)
    assert read_dec.decision == DecisionType.ALLOW

    ext_req = ToolCallRequest(
        user_id="usr_117",
        role="comms_manager",
        tool_name="send_external_email",
        data_classification=DataClassification.INTERNAL,
        parameters={"to": "partner@partner-trusted.com", "subject": "Update"},
    )
    ext_dec = engine.evaluate(ext_req)
    assert ext_dec.decision == DecisionType.HITL


def test_deterministic_multi_rule_selection_and_action_type(tmp_path: Path) -> None:
    policy_file = tmp_path / "custom_policies.yaml"
    policy_file.write_text(
        """
version: "1.0"
default_action: "DENY"
tool_risk_tiers:
  transfer_funds: 2
policies:
  - rule_id: "rule_no_hitl_low"
    role: "analyst"
    allowed_tools: ["transfer_funds"]
    allowed_actions: ["execute"]
    data_classification: ["Financial"]
    max_amount_usd: 100.0
    requires_hitl: false
    action: "ALLOW"
  - rule_id: "rule_hitl_high"
    role: "analyst"
    allowed_tools: ["transfer_funds"]
    allowed_actions: ["execute"]
    data_classification: ["Financial"]
    max_amount_usd: 500.0
    requires_hitl: true
    action: "ALLOW"
""",
        encoding="utf-8",
    )
    custom_engine = PolicyEngine(policy_file)

    # Disallowed action_type must be denied
    wrong_action = ToolCallRequest(
        user_id="usr_a",
        role="analyst",
        tool_name="transfer_funds",
        action_type="delete",
        data_classification=DataClassification.FINANCIAL,
        parameters={"amount_usd": 50.0},
    )
    assert custom_engine.evaluate(wrong_action).decision == DecisionType.DENY

    # Amount 50 matches both rules: fail-safe selection picks requires_hitl=True regardless of YAML order
    overlap_req = ToolCallRequest(
        user_id="usr_a",
        role="analyst",
        tool_name="transfer_funds",
        action_type="execute",
        data_classification=DataClassification.FINANCIAL,
        parameters={"amount_usd": 50.0},
    )
    overlap_dec = custom_engine.evaluate(overlap_req)
    assert overlap_dec.decision == DecisionType.HITL
    assert overlap_dec.matched_rule_id == "rule_hitl_high"

    # Amount 250 fails rule_no_hitl_low ($100) but passes rule_hitl_high ($500)
    tiered_req = ToolCallRequest(
        user_id="usr_a",
        role="analyst",
        tool_name="transfer_funds",
        action_type="execute",
        data_classification=DataClassification.FINANCIAL,
        parameters={"amount_usd": 250.0},
    )
    tiered_dec = custom_engine.evaluate(tiered_req)
    assert tiered_dec.decision == DecisionType.HITL
    assert tiered_dec.matched_rule_id == "rule_hitl_high"
