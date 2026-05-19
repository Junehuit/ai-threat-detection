from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

EventType = Literal["auth", "network", "process", "file", "cloud", "generic"]
FindingType = Literal["rule_match", "anomaly", "hybrid", "informational"]
Severity = Literal["low", "medium", "high", "critical"]


class EventCreate(BaseModel):
    source_name: str | None = None
    source_id: str | None = None
    event_type: EventType = "generic"
    severity_hint: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)
    analyze: bool = True


class EventOut(BaseModel):
    id: str
    source_id: str | None
    event_type: str
    severity_hint: str | None
    payload_json: dict[str, Any]
    received_at: datetime
    analyzed_at: datetime | None

    model_config = {"from_attributes": True}


class FindingOut(BaseModel):
    id: str
    event_id: str
    finding_type: str
    title: str
    detail: str | None
    confidence: float
    severity: str
    rule_id: str | None
    features_json: dict[str, Any] | None
    model_score: float | None
    created_at: datetime

    model_config = {"from_attributes": True}


class AlertOut(BaseModel):
    id: str
    finding_id: str
    status: str
    assigned_to: str | None
    notes: str | None
    updated_at: datetime

    model_config = {"from_attributes": True}


class RuleCreate(BaseModel):
    name: str
    description: str | None = None
    rule_type: Literal["pattern", "threshold", "ioc_list"]
    definition_json: dict[str, Any]
    severity: Severity = "medium"
    enabled: bool = True


class RuleOut(BaseModel):
    id: str
    name: str
    description: str | None
    rule_type: str
    definition_json: dict[str, Any]
    severity: str
    enabled: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class IngestResponse(BaseModel):
    event: EventOut
    findings: list[FindingOut]


class AnalyzeResponse(BaseModel):
    event_id: str
    findings: list[FindingOut]
