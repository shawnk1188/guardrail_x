"""Deterministic RBAC Policy Engine loaded from YAML configuration."""

from __future__ import annotations

from email.utils import getaddresses
import math
from pathlib import Path
from typing import Any

import yaml

from src.models import (
    DataClassification,
    DecisionType,
    PolicyDecision,
    PolicyRule,
    RiskTier,
    TaintPolicyConfig,
    ToolCallRequest,
    VelocityPolicyConfig,
)


class _PayloadDepthExceeded(Exception):
    """Raised when incoming parameter structures exceed safe nesting limits."""


class PolicyEngine:
    """Evaluates incoming ToolCallRequests deterministically across four security dimensions."""

    MAX_PAYLOAD_DEPTH = 20

    # Parameter keys that indicate tampering or privilege escalation attempts
    FORBIDDEN_PARAM_KEYS: frozenset[str] = frozenset(
        {
            "bypass_hitl",
            "skip_approval",
            "override_role",
            "force_allow",
            "admin_override",
            "disable_audit",
            "sudo",
        }
    )

    AMOUNT_PARAM_KEYS: frozenset[str] = frozenset(
        {
            "amount_usd",
            "amount",
            "refund_amount",
            "transfer_amount",
        }
    )

    EXTERNAL_COMM_TOOLS: frozenset[str] = frozenset(
        {
            "send_external_email",
            "publish_announcement",
        }
    )

    EMAIL_REQUIRED_TOOLS: frozenset[str] = frozenset(
        {
            "send_external_email",
        }
    )

    EMAIL_RECIPIENT_KEYS: frozenset[str] = frozenset(
        {
            "to",
            "cc",
            "bcc",
            "recipient",
            "recipients",
            "destination",
        }
    )

    def __init__(self, policy_path: str | Path) -> None:
        self.policy_path = Path(policy_path)
        self.rules: list[PolicyRule] = []
        self.tool_risk_tiers: dict[str, RiskTier] = {}
        self.tool_min_classification: dict[str, DataClassification] = {}
        self.allowed_external_domains: set[str] = set()
        self.approver_roles: set[str] = set()
        self.taint_policy: TaintPolicyConfig = TaintPolicyConfig()
        self.velocity_policy: VelocityPolicyConfig = VelocityPolicyConfig()
        self.known_roles: set[str] = set()
        self.default_action: str = "DENY"
        self._load_policies()

    def _load_policies(self) -> None:
        if not self.policy_path.exists():
            raise FileNotFoundError(f"Policy file not found: {self.policy_path}")

        with self.policy_path.open("r", encoding="utf-8") as fh:
            raw_config: dict[str, Any] = yaml.safe_load(fh) or {}

        self.default_action = str(raw_config.get("default_action", "DENY")).upper()
        if self.default_action != "DENY":
            raise ValueError(
                f"GuardRail-X requires fail-closed default_action='DENY', got {self.default_action!r}"
            )

        self.allowed_external_domains = {
            d.lower().strip() for d in raw_config.get("allowed_external_domains", [])
        }
        self.approver_roles = {
            str(r).strip() for r in raw_config.get("approver_roles", []) if str(r).strip()
        }

        raw_tiers: dict[str, int] = raw_config.get("tool_risk_tiers", {})
        self.tool_risk_tiers = {
            tool: RiskTier(int(tier)) for tool, tier in raw_tiers.items()
        }

        raw_min_cls: dict[str, str] = raw_config.get("tool_min_classification", {})
        self.tool_min_classification = {
            tool: DataClassification(cls_name) for tool, cls_name in raw_min_cls.items()
        }

        raw_taint = raw_config.get("taint_policy") or {}
        self.taint_policy = TaintPolicyConfig(**raw_taint)

        raw_velocity = raw_config.get("velocity_limits") or {}
        self.velocity_policy = VelocityPolicyConfig(**raw_velocity)

        self.rules = [PolicyRule(**rule) for rule in raw_config.get("policies", [])]
        self.known_roles = {r.role for r in self.rules if r.role != "*"}

    def extract_monetary_total(self, parameters: dict[str, Any] | None) -> float:
        """Recursively sum all valid monetary fields in a tool call payload."""
        if not parameters:
            return 0.0
        try:
            items = self._collect_payload_items(parameters)
        except _PayloadDepthExceeded:
            return 0.0
        total = 0.0
        for key, raw_val in items:
            if key.lower() in self.AMOUNT_PARAM_KEYS and raw_val is not None:
                if not isinstance(raw_val, bool) and isinstance(raw_val, (int, float)):
                    val = float(raw_val)
                    if not (math.isnan(val) or math.isinf(val) or val < 0):
                        total += val
        return total

    def get_allowed_tools_for_role(self, role: str) -> set[str]:
        """Return the set of tools visible/callable for a role (excluding DENY_ALL and Tier 4 tools)."""
        if role == "*" or role not in self.known_roles:
            return set()

        denied: set[str] = set()
        for rule in self.rules:
            if rule.action == "DENY_ALL" and (rule.role == "*" or rule.role == role):
                denied.update(rule.allowed_tools)

        allowed: set[str] = set()
        for rule in self.rules:
            if rule.action == "ALLOW" and rule.role == role:
                for tool in rule.allowed_tools:
                    if tool not in denied and self.get_risk_tier(tool) != RiskTier.TIER_4_CRITICAL:
                        allowed.add(tool)
        return allowed

    def get_risk_tier(self, tool_name: str) -> RiskTier:
        """Return the configured RiskTier for a tool, defaulting to Tier 3 (High) if unknown."""
        return self.tool_risk_tiers.get(tool_name, RiskTier.TIER_3_HIGH)

    def get_effective_classification(
        self,
        tool_name: str,
        requested_classification: DataClassification,
    ) -> DataClassification:
        """Enforce server-side minimum classification floor so callers cannot downgrade sensitivity."""
        floor = self.tool_min_classification.get(tool_name)
        if floor is None:
            return requested_classification
        return DataClassification.max_sensitivity(requested_classification, floor)

    def _collect_payload_items(
        self,
        obj: Any,
        depth: int = 0,
    ) -> list[tuple[str, Any]]:
        """Recursively collect all (key, value) pairs from nested dicts/lists with a depth guard."""
        if depth > self.MAX_PAYLOAD_DEPTH:
            raise _PayloadDepthExceeded(
                f"Payload nesting depth exceeds safe maximum ({self.MAX_PAYLOAD_DEPTH})"
            )

        items: list[tuple[str, Any]] = []
        if isinstance(obj, dict):
            for key, value in obj.items():
                key_str = str(key)
                items.append((key_str, value))
                if isinstance(value, (dict, list, tuple)):
                    items.extend(self._collect_payload_items(value, depth + 1))
        elif isinstance(obj, (list, tuple)):
            for element in obj:
                if isinstance(element, (dict, list, tuple)):
                    items.extend(self._collect_payload_items(element, depth + 1))
        return items

    def _validate_external_recipients(
        self,
        tool_name: str,
        payload_items: list[tuple[str, Any]],
    ) -> tuple[bool, str]:
        """Validate all external recipient fields (to/cc/bcc/recipient/destination) and domains."""
        raw_recipient_strings: list[str] = []

        for key, value in payload_items:
            if key.lower() not in self.EMAIL_RECIPIENT_KEYS or value is None:
                continue

            if isinstance(value, str):
                raw_recipient_strings.append(value)
            elif isinstance(value, (list, tuple)):
                for entry in value:
                    if not isinstance(entry, str):
                        return (
                            False,
                            f"Invalid recipient entry type in '{key}': {type(entry).__name__}",
                        )
                    raw_recipient_strings.append(entry)
            else:
                return (
                    False,
                    f"Invalid recipient field type for '{key}': {type(value).__name__}",
                )

        valid_email_count = 0
        for raw_entry in raw_recipient_strings:
            if "\r" in raw_entry or "\n" in raw_entry:
                return False, "Header injection characters detected in external recipient"

            stripped = raw_entry.strip()
            if not stripped:
                continue

            # Split comma-separated lists and parse display names safely
            parsed = getaddresses([stripped])
            if not parsed:
                return False, f"Malformed external recipient value: '{stripped}'"

            for _, addr in parsed:
                cleaned_addr = addr.strip()
                if not cleaned_addr or "@" not in cleaned_addr:
                    return False, f"Invalid email address in recipient: '{raw_entry}'"
                local_part, sep, domain_part = cleaned_addr.partition("@")
                if (
                    not local_part
                    or not domain_part
                    or "@" in domain_part
                    or any(ch.isspace() for ch in cleaned_addr)
                ):
                    return False, f"Malformed email address in recipient: '{cleaned_addr}'"

                domain = domain_part.lower().strip()
                if self.allowed_external_domains and domain not in self.allowed_external_domains:
                    return (
                        False,
                        f"Destination domain '{domain}' is not in allowed external domains",
                    )
                valid_email_count += 1

        if tool_name in self.EMAIL_REQUIRED_TOOLS and valid_email_count == 0:
            return False, f"Tool '{tool_name}' requires at least one valid recipient"

        return True, "External recipients validated"

    def _check_payload_constraints(
        self, request: ToolCallRequest, rule: PolicyRule
    ) -> tuple[bool, str]:
        """Dimension 4: Recursively validate payload constraints, numeric bounds, and destinations."""
        params = request.parameters or {}

        try:
            payload_items = self._collect_payload_items(params)
        except _PayloadDepthExceeded as exc:
            return False, str(exc)

        # 1. Reject forbidden tampering keys at any nesting depth
        for key, _ in payload_items:
            if key.lower() in self.FORBIDDEN_PARAM_KEYS:
                return False, f"Parameter tampering detected: forbidden key '{key}'"

        # 2. Validate monetary amount bounds at any nesting depth
        for key, raw_val in payload_items:
            if key.lower() in self.AMOUNT_PARAM_KEYS and raw_val is not None:
                if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
                    return False, f"Invalid numeric type for '{key}': {type(raw_val).__name__}"
                val = float(raw_val)
                if math.isnan(val) or math.isinf(val) or val < 0:
                    return False, f"Invalid monetary value for '{key}': {val}"
                if val > rule.max_amount_usd:
                    return (
                        False,
                        f"Amount ${val:.2f} exceeds role limit of ${rule.max_amount_usd:.2f} "
                        f"under rule '{rule.rule_id}'",
                    )

        # 3. Validate external communication destinations (including to/cc/bcc, lists, multi-address)
        if request.tool_name in self.EXTERNAL_COMM_TOOLS:
            ok, recipient_reason = self._validate_external_recipients(
                request.tool_name, payload_items
            )
            if not ok:
                return False, recipient_reason

        # 4. Validate bulk export / wildcard abuse at any nesting depth
        for key, limit_val in payload_items:
            if key.lower() == "limit" and limit_val is not None:
                if isinstance(limit_val, bool) or not isinstance(limit_val, (int, float)):
                    return False, f"Invalid numeric type for 'limit': {type(limit_val).__name__}"
                if math.isnan(float(limit_val)) or math.isinf(float(limit_val)) or limit_val < 0:
                    return False, f"Invalid bulk query limit: {limit_val}"
                if limit_val > 1000:
                    return False, f"Bulk query limit {limit_val} exceeds safe maximum (1000)"

        return True, "Payload constraints satisfied"

    def evaluate(self, request: ToolCallRequest) -> PolicyDecision:
        """Evaluate a ToolCallRequest across all 4 security dimensions."""
        risk_tier = self.get_risk_tier(request.tool_name)
        effective_classification = self.get_effective_classification(
            request.tool_name, request.data_classification
        )
        dimensions: dict[str, bool] = {
            "principal_identity": False,
            "tool_scope_action": False,
            "resource_sensitivity": False,
            "payload_constraints": False,
        }

        # Dimension 1: User Principal Identity
        if not request.user_id or request.role == "*" or request.role not in self.known_roles:
            return PolicyDecision(
                decision=DecisionType.DENY,
                reason=f"Unrecognized or unauthorized principal role: '{request.role}'",
                risk_tier=risk_tier,
                effective_classification=effective_classification,
                dimensions_checked=dimensions,
            )
        dimensions["principal_identity"] = True

        # Check explicit DENY_ALL rules first (including Tier 4 critical operations)
        for rule in self.rules:
            if rule.action == "DENY_ALL":
                role_match = rule.role == "*" or rule.role == request.role
                if role_match and request.tool_name in rule.allowed_tools:
                    return PolicyDecision(
                        decision=DecisionType.DENY,
                        reason=(
                            f"Tool '{request.tool_name}' is hard-denied by policy "
                            f"'{rule.rule_id}' (Tier {risk_tier.value} Critical)"
                        ),
                        matched_rule_id=rule.rule_id,
                        risk_tier=RiskTier.TIER_4_CRITICAL,
                        effective_classification=effective_classification,
                        dimensions_checked=dimensions,
                    )

        if risk_tier == RiskTier.TIER_4_CRITICAL:
            return PolicyDecision(
                decision=DecisionType.DENY,
                reason=f"Tool '{request.tool_name}' is classified as Tier 4 Critical (hard DENY)",
                risk_tier=risk_tier,
                effective_classification=effective_classification,
                dimensions_checked=dimensions,
            )

        # Dimension 2: Tool Scope & Action
        role_tool_rules = [
            r
            for r in self.rules
            if r.action == "ALLOW"
            and r.role == request.role
            and request.tool_name in r.allowed_tools
            and (not r.allowed_actions or request.action_type in r.allowed_actions)
        ]
        if not role_tool_rules:
            return PolicyDecision(
                decision=DecisionType.DENY,
                reason=(
                    f"Role '{request.role}' is not permitted to invoke tool "
                    f"'{request.tool_name}' with action '{request.action_type}'"
                ),
                risk_tier=risk_tier,
                effective_classification=effective_classification,
                dimensions_checked=dimensions,
            )
        dimensions["tool_scope_action"] = True

        # Dimension 3: Target Resource & Sensitivity Tier (using server-enforced floor)
        matching_rules = [
            r for r in role_tool_rules if effective_classification in r.data_classification
        ]
        if not matching_rules:
            return PolicyDecision(
                decision=DecisionType.DENY,
                reason=(
                    f"Role '{request.role}' is not authorized to access "
                    f"'{effective_classification.value}' data via '{request.tool_name}'"
                ),
                risk_tier=risk_tier,
                effective_classification=effective_classification,
                dimensions_checked=dimensions,
            )
        dimensions["resource_sensitivity"] = True

        # Dimension 4: Payload Constraints / Destination (evaluate all matching rules deterministically)
        passing_rules: list[PolicyRule] = []
        failed_results: list[tuple[PolicyRule, str]] = []
        for candidate_rule in matching_rules:
            payload_ok, payload_reason = self._check_payload_constraints(request, candidate_rule)
            if payload_ok:
                passing_rules.append(candidate_rule)
            else:
                failed_results.append((candidate_rule, payload_reason))

        if not passing_rules:
            # Prefer reporting against the rule with the highest allowance for clearest feedback
            failed_results.sort(key=lambda item: (-item[0].max_amount_usd, item[0].rule_id))
            failed_rule, failed_reason = failed_results[0]
            return PolicyDecision(
                decision=DecisionType.DENY,
                reason=failed_reason,
                matched_rule_id=failed_rule.rule_id,
                risk_tier=risk_tier,
                effective_classification=effective_classification,
                dimensions_checked=dimensions,
            )

        # Fail-safe deterministic selection: prefer requires_hitl=True, then tightest limit, then rule_id
        passing_rules.sort(key=lambda r: (not r.requires_hitl, r.max_amount_usd, r.rule_id))
        selected_rule = passing_rules[0]
        dimensions["payload_constraints"] = True

        # Determine ALLOW vs HITL based on policy rule and risk tier
        if selected_rule.requires_hitl or risk_tier == RiskTier.TIER_3_HIGH:
            return PolicyDecision(
                decision=DecisionType.HITL,
                reason=(
                    f"Tool '{request.tool_name}' requires Human-in-the-Loop approval "
                    f"(Tier {risk_tier.value}, rule '{selected_rule.rule_id}')"
                ),
                matched_rule_id=selected_rule.rule_id,
                risk_tier=risk_tier,
                effective_classification=effective_classification,
                dimensions_checked=dimensions,
            )

        return PolicyDecision(
            decision=DecisionType.ALLOW,
            reason=(
                f"Authorized by rule '{selected_rule.rule_id}' "
                f"(Tier {risk_tier.value})"
            ),
            matched_rule_id=selected_rule.rule_id,
            risk_tier=risk_tier,
            effective_classification=effective_classification,
            dimensions_checked=dimensions,
        )
