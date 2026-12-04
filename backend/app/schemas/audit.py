from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class AuditEventItem(BaseModel):
    id: int
    event_uid: str
    request_id: Optional[str] = None
    action_id: Optional[int] = None
    approval_id: Optional[int] = None
    conversation_id: Optional[int] = None
    user_id: Optional[int] = None
    event_type: str
    event_category: str
    severity: str
    source: Optional[str] = None
    tool_name: Optional[str] = None
    resource: Optional[str] = None
    risk_score: Optional[int] = None
    risk_level: str
    decision: str
    execution_status: str
    details: Optional[str] = None
    created_at: datetime


class AuditEventDetailResponse(AuditEventItem):
    metadata: Dict[str, Any] = Field(default_factory=dict)


class AuditEventsListResponse(BaseModel):
    total: int
    count: int
    limit: int
    offset: int
    events: List[AuditEventItem]


class AuditStatsResponse(BaseModel):
    total_events: int
    critical_events: int
    high_severity_events: int
    blocked_actions: int
    pending_approvals: int
    successful_executions: int


class AuditRelatedEventsResponse(BaseModel):
    anchor_event_id: str
    count: int
    events: List[AuditEventItem]
