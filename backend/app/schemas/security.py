from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class SecurityActionRequest(BaseModel):
    agent_id: Optional[int] = None
    conversation_id: Optional[int] = None
    tool_name: str = Field(..., min_length=1, max_length=120)
    arguments: Any = Field(default_factory=dict)
    source: str = Field(default="api", min_length=1, max_length=64)
    user_message: Optional[str] = Field(default=None, max_length=8000)
    external_content: Optional[str] = Field(default=None, max_length=16000)


class InjectionFindingsResponse(BaseModel):
    is_suspicious: bool
    detection_score: int
    matched_patterns: List[str]
    explanation: str
    severity: str


class RiskAssessmentResponse(BaseModel):
    risk_score: int
    risk_level: str
    risk_factors: List[str]
    explanation: str


class PolicyEvaluationResponse(BaseModel):
    policy_decision: str
    explicit_block: bool
    missing_policy: bool
    matched_policies: List[str]
    violations: List[str]
    reasons: List[str]


class ExecutionResultResponse(BaseModel):
    executed: bool
    status: str
    output: Any = None
    message: str


class SecurityPipelineResponse(BaseModel):
    request_id: str
    action_id: int
    source: str
    agent_id: Optional[int] = None
    conversation_id: Optional[int] = None
    tool_name: str
    proposed_arguments: Dict[str, Any]
    validation_errors: List[str]
    injection_detection: InjectionFindingsResponse
    risk_assessment: RiskAssessmentResponse
    policy_evaluation: PolicyEvaluationResponse
    final_decision: str
    decision_reason: str
    precedence_rule: str
    execution: ExecutionResultResponse


class SecurityEventItem(BaseModel):
    id: int
    action_id: Optional[int] = None
    event_type: str
    severity: str
    title: str
    description: Optional[str] = None
    detected_content: Optional[Dict[str, Any]] = None
    detection_source: str
    status: str
    created_at: datetime


class SecurityEventsListResponse(BaseModel):
    count: int
    events: List[SecurityEventItem]


class SecurityStatsResponse(BaseModel):
    total_actions_evaluated: int
    allowed_actions: int
    blocked_actions: int
    pending_approvals: int
    high_risk_actions: int
    detected_injection_attempts: int


class SecurityHealthResponse(BaseModel):
    status: str
    database_connected: bool
    active_policies_count: int
    services: Dict[str, str]
