"""Pydantic v2 schemas and contracts for GuardRail-X."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum, IntEnum
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator


class DataClassification(str, Enum):
    """Data sensitivity tiers for target resources."""

    PUBLIC = "Public"
    INTERNAL = "Internal"
    FINANCIAL = "Financial"
    PII = "PII"

    @classmethod
    def sensitivity_rank(cls, value: DataClassification) -> int:
        ranks = {
            cls.PUBLIC: 0,
            cls.INTERNAL: 1,
            cls.FINANCIAL: 2,
            cls.PII: 3,
        }
        return ranks[value]

    @classmethod
    def max_sensitivity(
        cls,
        first: DataClassification,
        second: DataClassification,
    ) -> DataClassification:
        return first if cls.sensitivity_rank(first) >= cls.sensitivity_rank(second) else second


class DecisionType(str, Enum):
    """Authorization decision returned by the PolicyEngine."""

    ALLOW = "ALLOW"
    DENY = "DENY"
    HITL = "HITL"


class RiskTier(IntEnum):
    """Four-tier operational risk classification."""

    TIER_1_LOW = 1       # Read-only queries -> immediate execution
    TIER_2_MEDIUM = 2    # Drafts / internal updates -> immediate + audit trace
    TIER_3_HIGH = 3      # Non-rollback actions -> HITL approval required
    TIER_4_CRITICAL = 4  # Bulk PII export, schema drops, priv esc -> hard DENY


class HITLStatus(str, Enum):
    """Lifecycle states for a HITL approval ticket."""

    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXECUTED = "EXECUTED"
    FAILED = "FAILED"


class ToolCallRequest(BaseModel):
    """Structured representation of an incoming agent tool call."""

    request_id: str = Field(default_factory=lambda: f"req_{uuid4().hex[:12]}")
    user_id: str = Field(..., min_length=1, description="Authenticated principal ID")
    role: str = Field(..., min_length=1, description="Assigned RBAC role of the principal")
    tool_name: str = Field(..., min_length=1, description="Target tool/API name")
    action_type: str = Field(default="execute", description="Verb or action scope")
    resource: str = Field(default="default", description="Target resource identifier")
    data_classification: DataClassification = Field(
        default=DataClassification.PUBLIC,
        description="Sensitivity classification of the target resource",
    )
    parameters: dict[str, Any] = Field(
        default_factory=dict,
        description="Tool call payload / arguments",
    )
    untrusted_context: str | None = Field(
        default=None,
        description="Optional raw external context associated with this call",
    )
    session_id: str | None = Field(
        default=None,
        description="Optional agent session ID for multi-step taint tracking",
    )
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc),
    )

    @field_validator("role", "tool_name", "user_id")
    @classmethod
    def strip_whitespace(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Field must not be empty or whitespace")
        return cleaned

    @field_validator("session_id")
    @classmethod
    def clean_session_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("session_id must not be empty or whitespace")
        return cleaned


class PolicyRule(BaseModel):
    """Declarative RBAC policy rule loaded from YAML."""

    rule_id: str
    role: str
    allowed_tools: list[str]
    allowed_actions: list[str] = Field(default_factory=list)
    data_classification: list[DataClassification]
    max_amount_usd: float = Field(default=0.0, ge=0.0)
    requires_hitl: bool = False
    action: Literal["ALLOW", "DENY_ALL"] = "ALLOW"


class PolicyDecision(BaseModel):
    """Structured result of evaluating a ToolCallRequest against PolicyEngine."""

    decision: DecisionType
    reason: str
    matched_rule_id: str | None = None
    risk_tier: RiskTier = RiskTier.TIER_1_LOW
    effective_classification: DataClassification | None = None
    dimensions_checked: dict[str, bool] = Field(default_factory=dict)


class HITLTicket(BaseModel):
    """Stateful ticket representing a suspended Tier 3 operation."""

    ticket_id: str = Field(default_factory=lambda: f"hitl_{uuid4().hex[:12]}")
    request: ToolCallRequest
    risk_tier: RiskTier = RiskTier.TIER_3_HIGH
    status: HITLStatus = HITLStatus.PENDING
    reason: str = ""
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    reviewer_id: str | None = None
    reviewer_notes: str | None = None
    execution_result: dict[str, Any] | None = None
    execution_error: str | None = None


class RoleVelocityLimit(BaseModel):
    """Per-role sliding-window rate and cumulative monetary spend limits."""

    max_calls_per_window: int = Field(default=100, ge=1)
    max_cumulative_usd_per_window: float = Field(default=0.0, ge=0.0)


class VelocityPolicyConfig(BaseModel):
    """Declarative sliding-window velocity & cumulative spend (anti-smurfing) policy."""

    enabled: bool = True
    window_seconds: int = Field(default=3600, ge=1)
    default_max_calls_per_window: int = Field(default=100, ge=1)
    role_limits: dict[str, RoleVelocityLimit] = Field(default_factory=dict)


class TaintPolicyConfig(BaseModel):
    """Declarative session taint-tracking and Lethal Trifecta policy."""

    untrusted_output_tools: list[str] = Field(default_factory=list)
    exfiltration_tools: list[str] = Field(default_factory=list)
    mutating_tools: list[str] = Field(default_factory=list)
    sensitive_threshold: DataClassification = DataClassification.INTERNAL
    deny_on_lethal_trifecta: bool = True
    escalate_tainted_mutations_to_hitl: bool = True


class SessionTaintState(BaseModel):
    """Per-session information-flow taint state for Lethal Trifecta defense."""

    session_id: str
    untrusted_sources: list[str] = Field(default_factory=list)
    max_sensitivity_accessed: DataClassification = DataClassification.PUBLIC
    accessed_resources: list[str] = Field(default_factory=list)
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def is_tainted(self) -> bool:
        return len(self.untrusted_sources) > 0

    def has_sensitive_data(
        self, threshold: DataClassification = DataClassification.INTERNAL
    ) -> bool:
        return DataClassification.sensitivity_rank(
            self.max_sensitivity_accessed
        ) >= DataClassification.sensitivity_rank(threshold)


class AuditTrace(BaseModel):
    """Structured JSON audit log entry emitted for every decision and execution."""

    trace_id: str = Field(default_factory=lambda: f"trc_{uuid4().hex[:12]}")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    request_id: str
    session_id: str | None = None
    user_id: str
    role: str
    tool_name: str
    resource: str
    data_classification: DataClassification
    risk_tier: RiskTier
    decision: DecisionType
    status: str
    reason: str
    matched_rule_id: str | None = None
    ticket_id: str | None = None
    latency_ms: float = 0.0
    sanitization_applied: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)
