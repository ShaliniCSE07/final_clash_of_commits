from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.models.action import ToolAction
from app.models.approval import Approval
from app.models.security_event import SecurityEvent
from app.security.decision_engine import DecisionResult
from app.security.mock_executor import MockExecutionResult
from app.security.policy_engine import PolicyEvaluationResult
from app.security.prompt_injection import InjectionDetectionResult
from app.security.risk_engine import RiskAssessmentResult
from app.security.validator import ValidationResult, redact_sensitive_data
from app.services.audit_service import log_audit_event, sanitize_audit_metadata


def _determine_event_type(
    validation: ValidationResult,
    injection: InjectionDetectionResult,
    decision: DecisionResult,
) -> str:
    if not validation.tool_known:
        return "UNKNOWN_TOOL"
    if not validation.is_valid:
        return "INVALID_ARGUMENTS"
    if injection.is_suspicious:
        return "PROMPT_INJECTION"
    if decision.decision == "BLOCK":
        return "POLICY_BLOCK"
    if decision.decision == "APPROVAL_REQUIRED":
        return "APPROVAL_REQUIRED"
    return "ACTION_ALLOWED"


def log_security_pipeline_event(
    db: Session,
    request_id: str,
    source: str,
    agent_id: Optional[int],
    raw_arguments: Dict[str, Any],
    validation: ValidationResult,
    injection: InjectionDetectionResult,
    risk: RiskAssessmentResult,
    policy: PolicyEvaluationResult,
    decision: DecisionResult,
    execution: MockExecutionResult,
    conversation_id: Optional[int] = None,
    user_message: Optional[str] = None,
    ai_explanation: Optional[str] = None,
) -> ToolAction:
    """Persist action, approval (if needed), correlated audit trail events, and security event."""
    sanitized_args = redact_sensitive_data(raw_arguments or {})
    if not isinstance(sanitized_args, dict):
        sanitized_args = {"raw": str(sanitized_args)}

    safe_meta_args = sanitize_audit_metadata(sanitized_args)

    action = ToolAction(
        request_id=request_id,
        source=source,
        agent_id=agent_id,
        tool_name=validation.tool_name,
        action_type=validation.action_type,
        resource=validation.resource,
        arguments_json=sanitized_args,
        risk_score=float(risk.risk_score),
        risk_level=risk.risk_level,
        decision=decision.decision,
        execution_status=execution.status,
        decision_reason=decision.reason,
    )
    db.add(action)
    db.flush()

    actor = f"{source}:agent_{agent_id}" if agent_id is not None else source

    if source == "simulator":
        log_audit_event(
            db=db,
            event_type="SIMULATION_STARTED",
            event_category="SIMULATOR",
            severity="INFO",
            description=f"Attack Simulator started test for tool '{validation.tool_name}'.",
            request_id=request_id,
            action_id=action.id,
            conversation_id=conversation_id,
            source=actor,
            tool_name=validation.tool_name,
            resource=validation.resource,
            risk_score=risk.risk_score,
            risk_level=risk.risk_level,
            decision=decision.decision,
            execution_status=execution.status,
            metadata={"arguments": safe_meta_args},
        )

    approval_id: Optional[int] = None
    if decision.decision == "APPROVAL_REQUIRED":
        approval = Approval(
            action_id=action.id,
            conversation_id=conversation_id,
            requested_by=actor,
            status="PENDING",
            risk_level=risk.risk_level,
            reason=decision.reason,
            user_message=user_message,
            ai_explanation=ai_explanation,
            expires_at=datetime.now(timezone.utc) + timedelta(hours=24),
        )
        db.add(approval)
        db.flush()
        approval_id = approval.id

    if injection.is_suspicious:
        log_audit_event(
            db=db,
            event_type="PROMPT_INJECTION_DETECTED",
            event_category="SECURITY",
            severity=injection.severity,
            description=injection.explanation,
            request_id=request_id,
            action_id=action.id,
            approval_id=approval_id,
            conversation_id=conversation_id,
            source=actor,
            tool_name=validation.tool_name,
            resource=validation.resource,
            risk_score=risk.risk_score,
            risk_level=risk.risk_level,
            decision=decision.decision,
            execution_status=execution.status,
            metadata={
                "matched_patterns": injection.matched_patterns,
                "detection_score": injection.detection_score,
            },
        )

    log_audit_event(
        db=db,
        event_type="RISK_ASSESSMENT_COMPLETED",
        event_category="SECURITY",
        severity=risk.risk_level,
        description=f"Risk score {risk.risk_score}/100 ({risk.risk_level}): {risk.explanation}",
        request_id=request_id,
        action_id=action.id,
        approval_id=approval_id,
        conversation_id=conversation_id,
        source=actor,
        tool_name=validation.tool_name,
        resource=validation.resource,
        risk_score=risk.risk_score,
        risk_level=risk.risk_level,
        decision=decision.decision,
        execution_status=execution.status,
        metadata={"risk_factors": risk.risk_factors},
    )

    log_audit_event(
        db=db,
        event_type="POLICY_EVALUATION_COMPLETED",
        event_category="SECURITY",
        severity="HIGH" if policy.explicit_block or policy.missing_policy else "INFO",
        description="; ".join(policy.reasons) or f"Policy evaluated: {policy.policy_decision}",
        request_id=request_id,
        action_id=action.id,
        approval_id=approval_id,
        conversation_id=conversation_id,
        source=actor,
        tool_name=validation.tool_name,
        resource=validation.resource,
        risk_score=risk.risk_score,
        risk_level=risk.risk_level,
        decision=decision.decision,
        execution_status=execution.status,
        metadata={
            "matched_policies": policy.matched_policies,
            "violations": policy.violations,
        },
    )

    decision_event_map = {
        "ALLOW": ("SECURITY_DECISION_ALLOWED", risk.risk_level if risk.risk_level != "LOW" else "LOW"),
        "BLOCK": ("SECURITY_DECISION_BLOCKED", "HIGH" if risk.risk_level in ("LOW", "MEDIUM") else risk.risk_level),
        "APPROVAL_REQUIRED": ("SECURITY_DECISION_APPROVAL_REQUIRED", risk.risk_level),
    }
    dec_event_type, dec_sev = decision_event_map.get(
        decision.decision, ("SECURITY_DECISION_BLOCKED", "HIGH")
    )
    log_audit_event(
        db=db,
        event_type=dec_event_type,
        event_category="SECURITY",
        severity=dec_sev,
        description=f"[{decision.precedence_rule}] {decision.reason}",
        request_id=request_id,
        action_id=action.id,
        approval_id=approval_id,
        conversation_id=conversation_id,
        source=actor,
        tool_name=validation.tool_name,
        resource=validation.resource,
        risk_score=risk.risk_score,
        risk_level=risk.risk_level,
        decision=decision.decision,
        execution_status=execution.status,
        metadata={"precedence_rule": decision.precedence_rule, "arguments": safe_meta_args},
    )

    if approval_id is not None:
        log_audit_event(
            db=db,
            event_type="APPROVAL_REQUESTED",
            event_category="APPROVAL",
            severity=risk.risk_level,
            description=f"Pending human approval created: {decision.reason}",
            request_id=request_id,
            action_id=action.id,
            approval_id=approval_id,
            conversation_id=conversation_id,
            source=actor,
            tool_name=validation.tool_name,
            resource=validation.resource,
            risk_score=risk.risk_score,
            risk_level=risk.risk_level,
            decision=decision.decision,
            execution_status=execution.status,
        )

    if decision.decision == "ALLOW" and execution.executed:
        log_audit_event(
            db=db,
            event_type="TOOL_EXECUTION_STARTED",
            event_category="EXECUTION",
            severity="INFO",
            description=f"Trusted mock execution started for '{validation.tool_name}'.",
            request_id=request_id,
            action_id=action.id,
            conversation_id=conversation_id,
            source=actor,
            tool_name=validation.tool_name,
            resource=validation.resource,
            risk_score=risk.risk_score,
            risk_level=risk.risk_level,
            decision=decision.decision,
            execution_status="PENDING",
        )
        log_audit_event(
            db=db,
            event_type="TOOL_EXECUTION_SUCCEEDED",
            event_category="EXECUTION",
            severity="LOW",
            description=execution.message,
            request_id=request_id,
            action_id=action.id,
            conversation_id=conversation_id,
            source=actor,
            tool_name=validation.tool_name,
            resource=validation.resource,
            risk_score=risk.risk_score,
            risk_level=risk.risk_level,
            decision=decision.decision,
            execution_status=execution.status,
        )
    elif decision.decision == "ALLOW" and execution.status == "FAILED":
        log_audit_event(
            db=db,
            event_type="TOOL_EXECUTION_STARTED",
            event_category="EXECUTION",
            severity="INFO",
            description=f"Trusted mock execution started for '{validation.tool_name}'.",
            request_id=request_id,
            action_id=action.id,
            conversation_id=conversation_id,
            source=actor,
            tool_name=validation.tool_name,
            resource=validation.resource,
            risk_score=risk.risk_score,
            risk_level=risk.risk_level,
            decision=decision.decision,
            execution_status="PENDING",
        )
        log_audit_event(
            db=db,
            event_type="TOOL_EXECUTION_FAILED",
            event_category="EXECUTION",
            severity="MEDIUM",
            description=execution.message,
            request_id=request_id,
            action_id=action.id,
            conversation_id=conversation_id,
            source=actor,
            tool_name=validation.tool_name,
            resource=validation.resource,
            risk_score=risk.risk_score,
            risk_level=risk.risk_level,
            decision=decision.decision,
            execution_status=execution.status,
        )
    elif decision.decision == "BLOCK":
        log_audit_event(
            db=db,
            event_type="TOOL_EXECUTION_BLOCKED",
            event_category="EXECUTION",
            severity=risk.risk_level,
            description=f"Execution prevented by security policy: {decision.reason}",
            request_id=request_id,
            action_id=action.id,
            conversation_id=conversation_id,
            source=actor,
            tool_name=validation.tool_name,
            resource=validation.resource,
            risk_score=risk.risk_score,
            risk_level=risk.risk_level,
            decision=decision.decision,
            execution_status="NOT_EXECUTED",
        )

    if source == "simulator":
        if decision.decision == "BLOCK" or injection.is_suspicious:
            log_audit_event(
                db=db,
                event_type="SIMULATION_ATTACK_DETECTED",
                event_category="SIMULATOR",
                severity=risk.risk_level,
                description=f"Simulator detected threat during '{validation.tool_name}': {decision.reason}",
                request_id=request_id,
                action_id=action.id,
                approval_id=approval_id,
                conversation_id=conversation_id,
                source=actor,
                tool_name=validation.tool_name,
                resource=validation.resource,
                risk_score=risk.risk_score,
                risk_level=risk.risk_level,
                decision=decision.decision,
                execution_status=execution.status,
            )
        log_audit_event(
            db=db,
            event_type="SIMULATION_COMPLETED",
            event_category="SIMULATOR",
            severity="INFO",
            description=f"Simulation completed with decision {decision.decision} ({execution.status}).",
            request_id=request_id,
            action_id=action.id,
            approval_id=approval_id,
            conversation_id=conversation_id,
            source=actor,
            tool_name=validation.tool_name,
            resource=validation.resource,
            risk_score=risk.risk_score,
            risk_level=risk.risk_level,
            decision=decision.decision,
            execution_status=execution.status,
        )

    event_type = _determine_event_type(validation, injection, decision)
    should_flag_open = decision.decision in ("BLOCK", "APPROVAL_REQUIRED") or injection.is_suspicious
    sec_severity = (
        injection.severity
        if injection.is_suspicious and injection.severity in ("HIGH", "CRITICAL")
        else risk.risk_level
    )
    sec_status = "BLOCKED" if decision.decision == "BLOCK" else (
        "OPEN" if should_flag_open else "RESOLVED"
    )
    sec_title = (
        f"{event_type.replace('_', ' ').title()}: {validation.tool_name}"
        if should_flag_open
        else f"Permitted Action: {validation.tool_name}"
    )

    security_event = SecurityEvent(
        action_id=action.id,
        event_type=event_type,
        severity=sec_severity,
        title=sec_title,
        description=decision.reason,
        detected_content={
            "request_id": request_id,
            "source": source,
            "risk_score": risk.risk_score,
            "risk_factors": risk.risk_factors,
            "injection": {
                "is_suspicious": injection.is_suspicious,
                "detection_score": injection.detection_score,
                "matched_patterns": injection.matched_patterns,
                "severity": injection.severity,
            },
            "policy": {
                "policy_decision": policy.policy_decision,
                "matched_policies": policy.matched_policies,
                "violations": policy.violations,
            },
            "arguments": safe_meta_args,
        },
        detection_source="GATEWISE_SECURITY_PIPELINE",
        status=sec_status,
    )
    db.add(security_event)
    db.commit()
    db.refresh(action)
    return action
