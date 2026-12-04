import uuid
from dataclasses import dataclass
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.security.decision_engine import DecisionResult, make_decision
from app.security.event_logger import log_security_pipeline_event
from app.security.mock_executor import MockExecutionResult, execute_mock_tool
from app.security.policy_engine import (
    PolicyEvaluationResult,
    evaluate_policies,
    load_active_risk_thresholds,
    load_active_sensitivity,
)
from app.security.prompt_injection import InjectionDetectionResult, detect_prompt_injection
from app.security.risk_engine import RiskAssessmentResult, assess_risk
from app.security.validator import ValidationResult, validate_tool_action


@dataclass
class PipelineResult:
    request_id: str
    action_id: int
    source: str
    agent_id: Optional[int]
    conversation_id: Optional[int]
    validation: ValidationResult
    injection: InjectionDetectionResult
    risk: RiskAssessmentResult
    policy: PolicyEvaluationResult
    decision: DecisionResult
    execution: MockExecutionResult


def run_security_pipeline(
    db: Session,
    tool_name: str,
    arguments: Dict[str, Any],
    source: str = "api",
    user_message: Optional[str] = None,
    external_content: Optional[str] = None,
    agent_id: Optional[int] = None,
    conversation_id: Optional[int] = None,
    ai_explanation: Optional[str] = None,
    request_id: Optional[str] = None,
    execute_if_allowed: bool = True,
) -> PipelineResult:
    """Central GATEWISE security pipeline coordinating all validation, detection, risk, policy, decision, execution, and logging."""
    correlation_id = request_id or uuid.uuid4().hex
    safe_args = arguments if isinstance(arguments, dict) else {}

    # 1. Input Validation
    validation = validate_tool_action(tool_name=tool_name, arguments=safe_args)

    # 2. Prompt Injection Detection (treat all supplied inputs as untrusted)
    sensitivity = load_active_sensitivity(db)
    injection = detect_prompt_injection(
        user_message=user_message,
        tool_name=tool_name,
        arguments=safe_args,
        external_content=external_content,
        sensitivity=sensitivity,
    )

    # 3. Deterministic Risk Assessment (using configured DB risk thresholds)
    active_thresholds = load_active_risk_thresholds(db)
    risk = assess_risk(
        validation=validation,
        injection=injection,
        arguments=validation.normalized_arguments if validation.is_valid else safe_args,
        thresholds=active_thresholds,
    )

    # 4. Security Policy Evaluation (reads SQLite policies; defaults to DENY / fails closed on error)
    try:
        policy = evaluate_policies(
            db=db,
            validation=validation,
            injection=injection,
            risk=risk,
            arguments=validation.normalized_arguments if validation.is_valid else safe_args,
        )
    except Exception:
        policy = PolicyEvaluationResult(
            policy_decision="BLOCK",
            explicit_block=True,
            missing_policy=True,
            matched_policies=[],
            violations=["Policy evaluation engine failed"],
            reasons=["Fail-closed: security policy evaluation encountered an error"],
        )

    # 5. Central Decision Engine
    decision = make_decision(
        validation=validation,
        injection=injection,
        risk=risk,
        policy=policy,
    )

    # 6. Branch: Execute ONLY when explicitly ALLOWed and execute_if_allowed=True
    if decision.decision == "ALLOW" and execute_if_allowed:
        execution = execute_mock_tool(
            tool_name=validation.tool_name,
            arguments=validation.normalized_arguments,
            decision=decision.decision,
        )
    elif decision.decision == "ALLOW":
        execution = MockExecutionResult(
            executed=False,
            status="NOT_EXECUTED",
            output=None,
            message="Evaluation mode: action permitted (execution not requested).",
        )
    elif decision.decision == "APPROVAL_REQUIRED":
        execution = MockExecutionResult(
            executed=False,
            status="PENDING",
            output=None,
            message="Execution withheld: awaiting human approval in Approval Center.",
        )
    else:
        execution = MockExecutionResult(
            executed=False,
            status="NOT_EXECUTED",
            output=None,
            message="Execution blocked by GATEWISE security pipeline.",
        )

    # 7. Security Event Logger (records every outcome)
    logged_action = log_security_pipeline_event(
        db=db,
        request_id=correlation_id,
        source=source,
        agent_id=agent_id,
        raw_arguments=safe_args,
        validation=validation,
        injection=injection,
        risk=risk,
        policy=policy,
        decision=decision,
        execution=execution,
        conversation_id=conversation_id,
        user_message=user_message,
        ai_explanation=ai_explanation,
    )

    return PipelineResult(
        request_id=correlation_id,
        action_id=logged_action.id,
        source=source,
        agent_id=agent_id,
        conversation_id=conversation_id,
        validation=validation,
        injection=injection,
        risk=risk,
        policy=policy,
        decision=decision,
        execution=execution,
    )
