"""Data models for the Small Office SOC Triage Console (Day 1)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

SourceType = Literal["linux", "windows"]
Severity = Literal["low", "medium", "high", "critical"]
AlertStatus = Literal["open", "in_review", "closed"]
CaseStatus = Literal["open", "investigating", "closed"]
CaseVerdict = Literal["true_positive", "false_positive", "benign_suspicious", "unknown"]
AgentRunStatus = Literal["pending", "completed", "failed", "timeout", "fallback"]


class SourceModel(BaseModel):
    id: int | None = None
    name: str
    source_type: SourceType
    host: str
    log_path: str
    created_at: str


class EventModel(BaseModel):
    id: int | None = None
    source_id: int
    event_uid: str
    timestamp: str
    source_type: SourceType
    event_type: str
    event_id: str | None = None
    host: str
    username: str | None = None
    src_ip: str | None = None
    severity: Severity = "low"
    raw_log: str
    parsed: dict[str, Any] = Field(default_factory=dict)


class AlertModel(BaseModel):
    id: int | None = None
    alert_uid: str
    rule_id: str
    rule_title: str
    severity: Severity
    status: AlertStatus = "open"
    host: str | None = None
    username: str | None = None
    src_ip: str | None = None
    first_seen: str
    last_seen: str
    event_count: int
    event_ids: list[int] = Field(default_factory=list)
    summary: str
    created_at: str


class CaseModel(BaseModel):
    """Reserved for Day 3 analyst case management."""

    id: int | None = None
    alert_id: int
    title: str
    status: CaseStatus = "open"
    verdict: CaseVerdict | None = None
    close_reason: str | None = None
    analyst_notes: str | None = None
    created_at: str
    updated_at: str


class AgentRunModel(BaseModel):
    """Reserved for Day 2 local Qwen agent investigation runs."""

    id: int | None = None
    alert_id: int
    model_name: str
    status: AgentRunStatus
    tool_calls: list[dict[str, Any]] = Field(default_factory=list)
    evidence_ids: list[int] = Field(default_factory=list)
    summary: str | None = None
    duration_ms: int | None = None
    created_at: str


class StatsSummary(BaseModel):
    sources: int
    total_events: int
    linux_events: int
    windows_events: int
    total_alerts: int
    high_alerts: int
    critical_alerts: int


class CaseCommentCreate(BaseModel):
    author: str = Field(default="analyst", max_length=64)
    body: str = Field(min_length=1, max_length=2000)


class CaseTriageUpdate(BaseModel):
    status: CaseStatus
    verdict: CaseVerdict | None = None
    close_reason: str | None = Field(default=None, max_length=300)
    analyst_notes: str | None = Field(default=None, max_length=2000)
