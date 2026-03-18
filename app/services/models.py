from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, Field, field_validator


class Priority(str, Enum):
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"
    SUPPRESSED = "已抑制"


class ScoreComponent(BaseModel):
    label: str
    points: float
    reason: str


class WorkflowFields(BaseModel):
    workflow_status: str = "待研判"
    workflow_owner: str | None = None
    workflow_note: str = ""
    workflow_updated_by: str | None = None
    workflow_updated_at: datetime | None = None


class AlertRecord(BaseModel):
    alert_id: str
    timestamp: datetime
    source: str
    rule_name: str
    tactic: str
    technique_id: str
    technique_name: str
    severity: int = Field(ge=1, le=5)
    host: str
    user: str
    src_ip: str
    dest_ip: str | None = None
    asset_criticality: int = Field(ge=1, le=5)
    sensor_confidence: int = Field(ge=0, le=100)
    intel_confidence: int = Field(ge=0, le=100)
    false_positive_likelihood: int = Field(ge=0, le=100)
    privilege_level: str
    evidence_count: int = Field(ge=1)
    tags: list[str] = Field(default_factory=list)
    indicator: str | None = None
    environment: str
    business_unit: str
    campaign: str | None = None
    description: str

    @field_validator("timestamp", mode="before")
    @classmethod
    def normalize_timestamp(cls, value: str | datetime) -> datetime:
        if isinstance(value, datetime):
            parsed = value
        else:
            raw = value.replace("Z", "+00:00")
            parsed = datetime.fromisoformat(raw)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)

    @field_validator("tags", mode="before")
    @classmethod
    def normalize_tags(cls, value: list[str] | str | None) -> list[str]:
        if not value:
            return []
        if isinstance(value, str):
            raw_items = value.replace(";", ",").replace("|", ",").split(",")
        else:
            raw_items = value
        normalized = {
            str(item).strip().lower().replace(" ", "_").replace("-", "_")
            for item in raw_items
            if str(item).strip()
        }
        return sorted(normalized)

    @field_validator("privilege_level", mode="before")
    @classmethod
    def normalize_privilege(cls, value: str) -> str:
        return value.strip().lower().replace(" ", "_")


class ProcessedAlert(AlertRecord, WorkflowFields):
    fingerprint: str = ""
    duplicate_count: int = 1
    suppressed: bool = False
    status: str = "actionable"
    suppression_reasons: list[str] = Field(default_factory=list)
    parent_alert_id: str | None = None
    score: float = 0.0
    priority: str = Priority.P4.value
    score_components: list[ScoreComponent] = Field(default_factory=list)
    primary_reason: str = ""
    triage_recommendation: str = ""
    sla_minutes: int = 480
    case_id: str | None = None
    case_name: str | None = None


class CaseSummary(WorkflowFields):
    case_id: str
    case_name: str
    campaign: str | None = None
    priority: str
    score: float
    status: str
    recommended_owner: str
    alert_count: int
    host_count: int
    user_count: int
    tactic_count: int
    first_seen: datetime
    last_seen: datetime
    hosts: list[str]
    users: list[str]
    tactics: list[str]
    alert_ids: list[str]
    recommended_actions: list[str]
    storyline: str


class CaseDetail(BaseModel):
    case: CaseSummary
    alerts: list[ProcessedAlert]


class MetricPoint(BaseModel):
    label: str
    value: float


class TimelinePoint(BaseModel):
    bucket: str
    actionable: int
    suppressed: int


class DashboardSummary(BaseModel):
    total_alerts: int
    actionable_alerts: int
    suppressed_alerts: int
    suppression_rate: float
    p1_alerts: int
    p2_alerts: int
    active_cases: int
    highest_case_score: float
    mean_actionable_score: float


class DashboardPayload(BaseModel):
    generated_at: datetime
    summary: DashboardSummary
    priority_distribution: list[MetricPoint]
    tactic_distribution: list[MetricPoint]
    suppression_reasons: list[MetricPoint]
    timeline: list[TimelinePoint]
    latest_actionable: list[ProcessedAlert]
    suppressed_alerts: list[ProcessedAlert]
    cases: list[CaseSummary]


class PriorityThresholds(BaseModel):
    p1: float = 85.0
    p2: float = 70.0
    p3: float = 55.0


class ScoringPolicy(BaseModel):
    severity_multiplier: float = 4.2
    asset_criticality_multiplier: float = 3.2
    threat_intelligence_multiplier: float = 0.12
    sensor_confidence_multiplier: float = 0.08
    false_positive_penalty_multiplier: float = 0.18
    duplicate_bonus_multiplier: float = 1.5
    evidence_cap: float = 8.0
    behavior_tag_bonus_limit: float = 10.0
    case_stage_bonus_multiplier: float = 4.0
    case_stage_bonus_limit: float = 16.0
    case_host_spread_bonus: float = 2.5
    case_user_spread_bonus: float = 1.5
    case_spread_bonus_limit: float = 12.0
    case_intel_bonus_multiplier: float = 0.05
    case_intel_bonus_limit: float = 5.0
    case_privileged_bonus: float = 5.0
    duplicate_window_minutes: int = 45
    correlation_window_hours: int = 18
    benign_context_false_positive_threshold: int = 70
    high_noise_false_positive_threshold: int = 85
    low_intel_threshold: int = 20
    low_criticality_threshold: int = 3
    thresholds: PriorityThresholds = Field(default_factory=PriorityThresholds)
    tactic_weights: dict[str, float] = Field(default_factory=dict)
    privilege_weights: dict[str, float] = Field(default_factory=dict)
    tag_bonuses: dict[str, float] = Field(default_factory=dict)
    benign_context_tags: list[str] = Field(default_factory=list)
    sla_by_priority: dict[str, int] = Field(default_factory=dict)


class AdHocAlertRequest(AlertRecord):
    alert_id: str = "ADHOC-001"
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class WorkflowUpdateRequest(BaseModel):
    workflow_status: str = Field(min_length=1, max_length=40)
    workflow_owner: str | None = Field(default=None, max_length=80)
    workflow_note: str = Field(default="", max_length=1000)


class UserProfile(BaseModel):
    username: str
    display_name: str
    role: str


class LoginRequest(BaseModel):
    username: str
    password: str


class LoginResponse(BaseModel):
    authenticated: bool
    user: UserProfile | None = None
    message: str = ""


class DatasetUploadResponse(BaseModel):
    message: str
    total_alerts: int
    actionable_alerts: int
    suppressed_alerts: int


class OperationResponse(BaseModel):
    message: str


class PolicySummary(BaseModel):
    policy: ScoringPolicy
    message: str = ""
