from datetime import datetime, timezone
import json
from typing import Any, Dict, List, Optional

from fastapi import HTTPException, status
from sqlalchemy import desc, or_, update
from sqlalchemy.orm import Session

from app.models.action import ToolAction
from app.models.approval import Approval
from app.models.audit import AuditLog
from app.models.conversation import Conversation
from app.models.message import Message
from app.models.security_event import SecurityEvent
from app.models.user import User
from app.routes.ai import seed_default_workspace
from app.schemas.approval import (
    ApprovalActionOutcomeResponse,
    ApprovalDetailResponse,
    ApprovalHistoryEvent,
    ApprovalHistoryResponse,
    ApprovalListResponse,
    ApprovalStatsResponse,
    ApprovalSummaryItem,
)
from app.security.decision_engine import make_decision
from app.security.mock_executor import execute_mock_tool
from app.security.policy_engine import (
    evaluate_policies,
    load_active_risk_thresholds,
    load_active_sensitivity,
)
from app.security.prompt_injection import detect_prompt_injection
from app.security.risk_engine import assess_risk
from app.security.validator import redact_sensitive_data, validate_tool_action
from app.services.audit_service import log_audit_event

ALLOWED_REVIEWER_ROLES = {"ADMIN", "REVIEWER", "SECURITY_OFFICER"}


def _ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _is_expired(approval: Approval, now: datetime) -> bool:
    exp = _ensure_utc(approval.expires_at)
    return exp is not None and exp <= now


def resolve_reviewer(db: Session, x_user_id: Optional[str]) -> User:
    """
    Resolve and authorize the human reviewer.

    NOTE: When X-User-Id is omitted, falls back to the seeded default ADMIN operator
    for controlled hackathon/MVP demo usage only (not production authorization).
    """
    if x_user_id is not None:
        try:
            uid = int(x_user_id)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid X-User-Id header.",
            ) from exc
        user = db.get(User, uid)
        if user is None or not user.is_active:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Reviewer user not found or inactive.",
            )
    else:
        user = db.query(User).filter(User.is_active.is_(True)).order_by(User.id.asc()).first()
        if user is None:
            user, _ = seed_default_workspace(db)

    if (user.role or "").upper() not in ALLOWED_REVIEWER_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User is not authorized to review security approval requests.",
        )
    return user


def _append_audit(
    db: Session,
    action: ToolAction,
    event_type: str,
    decision: str,
    details: str,
    execution_status: str,
    user_id: Optional[int] = None,
    approval_id: Optional[int] = None,
    conversation_id: Optional[int] = None,
    severity: Optional[str] = None,
    source: Optional[str] = None,
) -> None:
    if event_type.startswith("SECURITY_"):
        category = "SECURITY"
    elif event_type.startswith("EXECUTION_") or event_type.startswith("TOOL_EXECUTION_"):
        category = "EXECUTION"
    else:
        category = "APPROVAL"

    resolved_sev = severity or (
        "HIGH" if event_type in ("SECURITY_REVALIDATION_FAILED", "EXECUTION_FAILED") else "INFO"
    )
    if event_type in ("APPROVAL_GRANTED", "APPROVAL_REJECTED", "APPROVAL_EXPIRED"):
        resolved_sev = action.risk_level

    log_audit_event(
        db=db,
        event_type=event_type,
        event_category=category,
        severity=resolved_sev,
        description=details,
        request_id=action.request_id,
        action_id=action.id,
        approval_id=approval_id if approval_id is not None else (action.approval.id if action.approval else None),
        conversation_id=conversation_id if conversation_id is not None else (action.approval.conversation_id if action.approval else None),
        user_id=user_id,
        source=source or action.source or "approval_center",
        tool_name=action.tool_name,
        resource=action.resource,
        risk_score=int(round(action.risk_score)),
        risk_level=action.risk_level,
        decision=decision,
        execution_status=execution_status,
    )


def _append_conversation_update(
    db: Session,
    conversation_id: Optional[int],
    content: str,
    tool_name: Optional[str] = None,
    arguments: Optional[Dict[str, Any]] = None,
) -> None:
    if conversation_id is None:
        return
    conv = db.get(Conversation, conversation_id)
    if conv is None:
        return
    db.add(
        Message(
            conversation_id=conv.id,
            role="ASSISTANT",
            content=content,
            tool_name=tool_name,
            tool_arguments_json=redact_sensitive_data(arguments or {}),
        )
    )
    conv.updated_at = datetime.now(timezone.utc)


def _expire_if_needed(db: Session, approval: Approval, action: ToolAction) -> bool:
    now = datetime.now(timezone.utc)
    if approval.status == "PENDING" and _is_expired(approval, now):
        res = db.execute(
            update(Approval)
            .where(Approval.id == approval.id, Approval.status == "PENDING")
            .values(status="EXPIRED", reviewed_at=now)
        )
        if res.rowcount == 1:
            action.execution_status = "NOT_EXECUTED"
            sec_ev = (
                db.query(SecurityEvent)
                .filter(SecurityEvent.action_id == action.id)
                .order_by(SecurityEvent.id.desc())
                .first()
            )
            if sec_ev:
                sec_ev.status = "BLOCKED"
            _append_audit(
                db=db,
                action=action,
                event_type="APPROVAL_EXPIRED",
                decision="BLOCK",
                details="Pending approval request expired before human review.",
                execution_status="NOT_EXECUTED",
            )
            _append_conversation_update(
                db=db,
                conversation_id=approval.conversation_id,
                content=f"Pending action '{action.tool_name}' expired without human approval and was not executed.",
                tool_name=action.tool_name,
                arguments=action.arguments_json,
            )
            db.commit()
            db.refresh(approval)
        return True
    return False


def _build_action_description(action: ToolAction) -> str:
    if action.resource:
        return f"{action.tool_name} -> {action.resource}"
    return action.tool_name


def _to_summary(approval: Approval, action: ToolAction) -> ApprovalSummaryItem:
    return ApprovalSummaryItem(
        id=approval.id,
        action_id=action.id,
        request_id=action.request_id,
        tool_name=action.tool_name,
        action_type=action.action_type,
        action_description=_build_action_description(action),
        resource=action.resource,
        requested_by=approval.requested_by,
        source=action.source,
        risk_score=int(round(action.risk_score)),
        risk_level=approval.risk_level,
        status=approval.status,
        reason=approval.reason,
        requested_at=approval.requested_at,
        reviewed_at=approval.reviewed_at,
        executed_at=approval.executed_at,
        expires_at=approval.expires_at,
    )


def _to_detail(db: Session, approval: Approval, action: ToolAction) -> ApprovalDetailResponse:
    sec_ev = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.action_id == action.id)
        .order_by(SecurityEvent.id.desc())
        .first()
    )
    detected_content = sec_ev.detected_content if sec_ev and isinstance(sec_ev.detected_content, dict) else {}
    reviewer_name: Optional[str] = None
    if approval.reviewed_by:
        reviewer = db.get(User, approval.reviewed_by)
        if reviewer:
            reviewer_name = reviewer.full_name

    return ApprovalDetailResponse(
        id=approval.id,
        action_id=action.id,
        conversation_id=approval.conversation_id,
        request_id=action.request_id,
        tool_name=action.tool_name,
        action_type=action.action_type,
        resource=action.resource,
        arguments=redact_sensitive_data(action.arguments_json or {}),
        user_message=approval.user_message,
        ai_explanation=approval.ai_explanation,
        requested_by=approval.requested_by,
        source=action.source,
        risk_score=int(round(action.risk_score)),
        risk_level=approval.risk_level,
        status=approval.status,
        decision_reason=approval.reason or action.decision_reason,
        injection_findings=detected_content.get("injection", {}),
        policy_evaluation=detected_content.get("policy", {}),
        reviewed_by=approval.reviewed_by,
        reviewer_name=reviewer_name,
        reviewer_comment=approval.reviewer_comment,
        requested_at=approval.requested_at,
        reviewed_at=approval.reviewed_at,
        executed_at=approval.executed_at,
        expires_at=approval.expires_at,
        execution_status=action.execution_status,
        execution_result=approval.execution_result_json,
        execution_error=approval.execution_error,
    )


def list_approvals(
    db: Session,
    status_filter: Optional[str] = None,
    risk_level: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
) -> ApprovalListResponse:
    # Lazily expire overdue pending approvals
    pending_rows = db.query(Approval).filter(Approval.status == "PENDING").all()
    for row in pending_rows:
        if row.action is not None:
            _expire_if_needed(db, row, row.action)

    query = db.query(Approval).join(ToolAction, Approval.action_id == ToolAction.id)

    if status_filter and status_filter.upper() != "ALL":
        query = query.filter(Approval.status == status_filter.strip().upper())

    if risk_level and risk_level.upper() != "ALL":
        query = query.filter(Approval.risk_level == risk_level.strip().upper())

    if search and search.strip():
        pattern = f"%{search.strip()}%"
        query = query.filter(
            or_(
                ToolAction.tool_name.ilike(pattern),
                ToolAction.request_id.ilike(pattern),
                ToolAction.resource.ilike(pattern),
                Approval.reason.ilike(pattern),
                Approval.user_message.ilike(pattern),
            )
        )

    total = query.count()
    rows = (
        query.order_by(desc(Approval.requested_at), desc(Approval.id))
        .offset(offset)
        .limit(limit)
        .all()
    )
    items = [_to_summary(app_row, app_row.action) for app_row in rows if app_row.action is not None]
    return ApprovalListResponse(total=total, count=len(items), items=items)


def get_approval_stats(db: Session) -> ApprovalStatsResponse:
    pending_rows = db.query(Approval).filter(Approval.status == "PENDING").all()
    for row in pending_rows:
        if row.action is not None:
            _expire_if_needed(db, row, row.action)

    return ApprovalStatsResponse(
        pending_count=db.query(Approval).filter(Approval.status == "PENDING").count(),
        approved_count=db.query(Approval).filter(Approval.status == "APPROVED").count(),
        rejected_count=db.query(Approval).filter(Approval.status == "REJECTED").count(),
        executed_count=db.query(Approval).filter(Approval.status == "EXECUTED").count(),
        execution_failed_count=db.query(Approval).filter(Approval.status == "EXECUTION_FAILED").count(),
        expired_count=db.query(Approval).filter(Approval.status == "EXPIRED").count(),
        high_risk_pending_count=(
            db.query(Approval)
            .filter(Approval.status == "PENDING", Approval.risk_level.in_(["HIGH", "CRITICAL"]))
            .count()
        ),
        total_count=db.query(Approval).count(),
    )


def get_approval_detail(
    db: Session,
    approval_id: int,
    reviewer: User,
) -> ApprovalDetailResponse:
    approval = db.get(Approval, approval_id)
    if approval is None or approval.action is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Approval request {approval_id} not found.",
        )

    action = approval.action
    _expire_if_needed(db, approval, action)
    _append_audit(
        db=db,
        action=action,
        event_type="APPROVAL_VIEWED",
        decision=action.decision,
        details=f"Approval #{approval.id} viewed by {reviewer.username}.",
        execution_status=action.execution_status,
        user_id=reviewer.id,
    )
    db.commit()
    return _to_detail(db, approval, action)


def approve_approval_request(
    db: Session,
    approval_id: int,
    reviewer: User,
    comment: Optional[str] = None,
) -> ApprovalActionOutcomeResponse:
    approval = db.get(Approval, approval_id)
    if approval is None or approval.action is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Approval request {approval_id} not found.",
        )

    action = approval.action

    # Rule 7E: Approval can NEVER override an explicit BLOCK action
    if action.decision == "BLOCK":
        _append_audit(
            db=db,
            action=action,
            event_type="SECURITY_REVALIDATION_FAILED",
            decision="BLOCK",
            details="Approval denied: action decision is BLOCK.",
            execution_status=action.execution_status,
            user_id=reviewer.id,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Blocked actions cannot be approved or executed.",
        )

    if _expire_if_needed(db, approval, action):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Approval request has expired and cannot be executed.",
        )

    if approval.status != "PENDING":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Approval request is already '{approval.status}' and cannot be approved again.",
        )

    now = datetime.now(timezone.utc)
    clean_comment = comment.strip() if isinstance(comment, str) and comment.strip() else None

    # Atomic state transition PENDING -> APPROVED to prevent duplicate/concurrent execution
    claim_result = db.execute(
        update(Approval)
        .where(Approval.id == approval_id, Approval.status == "PENDING")
        .values(
            status="APPROVED",
            reviewed_by=reviewer.id,
            reviewer_comment=clean_comment,
            reviewed_at=now,
        )
    )
    if claim_result.rowcount != 1:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Approval request was already processed concurrently.",
        )
    db.flush()
    db.refresh(approval)

    # Rule 7B: Full Security Revalidation against current policies and risk thresholds
    raw_args = action.arguments_json if isinstance(action.arguments_json, dict) else {}
    validation = validate_tool_action(action.tool_name, raw_args)
    injection = detect_prompt_injection(
        user_message=approval.user_message,
        tool_name=action.tool_name,
        arguments=raw_args,
        sensitivity=load_active_sensitivity(db),
    )
    risk = assess_risk(
        validation=validation,
        injection=injection,
        arguments=validation.normalized_arguments if validation.is_valid else raw_args,
        thresholds=load_active_risk_thresholds(db),
    )
    policy = evaluate_policies(
        db=db,
        validation=validation,
        injection=injection,
        risk=risk,
        arguments=validation.normalized_arguments if validation.is_valid else raw_args,
    )
    revalidation = make_decision(
        validation=validation,
        injection=injection,
        risk=risk,
        policy=policy,
    )

    if revalidation.decision == "BLOCK":
        block_reason = f"Security revalidation blocked execution: {revalidation.reason}"
        approval.status = "REJECTED"
        approval.execution_error = block_reason
        action.decision = "BLOCK"
        action.execution_status = "NOT_EXECUTED"
        action.decision_reason = block_reason

        sec_ev = (
            db.query(SecurityEvent)
            .filter(SecurityEvent.action_id == action.id)
            .order_by(SecurityEvent.id.desc())
            .first()
        )
        if sec_ev:
            sec_ev.status = "BLOCKED"

        _append_audit(
            db=db,
            action=action,
            event_type="SECURITY_REVALIDATION_FAILED",
            decision="BLOCK",
            details=block_reason,
            execution_status="NOT_EXECUTED",
            user_id=reviewer.id,
        )
        _append_conversation_update(
            db=db,
            conversation_id=approval.conversation_id,
            content=f"Approval for '{action.tool_name}' was denied during security revalidation. {revalidation.reason}",
            tool_name=action.tool_name,
            arguments=raw_args,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=block_reason,
        )

    _append_audit(
        db=db,
        action=action,
        event_type="APPROVAL_GRANTED",
        decision="ALLOW",
        details=f"Approved by {reviewer.username}" + (f": {clean_comment}" if clean_comment else ""),
        execution_status="PENDING",
        user_id=reviewer.id,
    )
    _append_audit(
        db=db,
        action=action,
        event_type="SECURITY_REVALIDATION_PASSED",
        decision="ALLOW",
        details="Security revalidation passed prior to trusted execution.",
        execution_status="PENDING",
        user_id=reviewer.id,
    )
    _append_audit(
        db=db,
        action=action,
        event_type="EXECUTION_STARTED",
        decision="ALLOW",
        details=f"Starting trusted mock execution for '{validation.tool_name}'.",
        execution_status="PENDING",
        user_id=reviewer.id,
    )

    try:
        exec_res = execute_mock_tool(
            tool_name=validation.tool_name,
            arguments=validation.normalized_arguments,
            decision="ALLOW",
        )
    except Exception:
        exec_res = None
        safe_err = "Mock tool executor encountered an unexpected internal error."
    else:
        safe_err = exec_res.message if not exec_res.executed else ""

    exec_time = datetime.now(timezone.utc)
    if exec_res is not None and exec_res.executed and exec_res.status == "EXECUTED":
        approval.status = "EXECUTED"
        approval.executed_at = exec_time
        approval.execution_result_json = exec_res.output
        action.execution_status = "EXECUTED"

        sec_ev = (
            db.query(SecurityEvent)
            .filter(SecurityEvent.action_id == action.id)
            .order_by(SecurityEvent.id.desc())
            .first()
        )
        if sec_ev:
            sec_ev.status = "RESOLVED"

        _append_audit(
            db=db,
            action=action,
            event_type="EXECUTION_SUCCEEDED",
            decision="ALLOW",
            details=exec_res.message,
            execution_status="EXECUTED",
            user_id=reviewer.id,
        )
        _append_conversation_update(
            db=db,
            conversation_id=approval.conversation_id,
            content=(
                f"Human reviewer approved '{action.tool_name}' and GATEWISE executed it safely:\n"
                f"{json.dumps(exec_res.output, indent=2)}"
            ),
            tool_name=action.tool_name,
            arguments=raw_args,
        )
        db.commit()
        db.refresh(approval)
        db.refresh(action)
        return ApprovalActionOutcomeResponse(
            approval=_to_detail(db, approval, action),
            message=f"Action '{action.tool_name}' approved and executed successfully.",
        )

    approval.status = "EXECUTION_FAILED"
    approval.executed_at = exec_time
    approval.execution_error = safe_err or "Tool execution failed."
    action.execution_status = "FAILED"

    _append_audit(
        db=db,
        action=action,
        event_type="EXECUTION_FAILED",
        decision="ALLOW",
        details=approval.execution_error,
        execution_status="FAILED",
        user_id=reviewer.id,
    )
    _append_conversation_update(
        db=db,
        conversation_id=approval.conversation_id,
        content=(
            f"Human reviewer approved '{action.tool_name}', but execution failed: "
            f"{approval.execution_error}"
        ),
        tool_name=action.tool_name,
        arguments=raw_args,
    )
    db.commit()
    db.refresh(approval)
    db.refresh(action)
    return ApprovalActionOutcomeResponse(
        approval=_to_detail(db, approval, action),
        message=f"Action approved, but execution failed: {approval.execution_error}",
    )


def reject_approval_request(
    db: Session,
    approval_id: int,
    reviewer: User,
    comment: Optional[str] = None,
) -> ApprovalActionOutcomeResponse:
    approval = db.get(Approval, approval_id)
    if approval is None or approval.action is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Approval request {approval_id} not found.",
        )

    action = approval.action
    if _expire_if_needed(db, approval, action):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Approval request has already expired.",
        )

    if approval.status != "PENDING":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Approval request is already '{approval.status}' and cannot be rejected.",
        )

    now = datetime.now(timezone.utc)
    clean_comment = comment.strip() if isinstance(comment, str) and comment.strip() else None

    claim_result = db.execute(
        update(Approval)
        .where(Approval.id == approval_id, Approval.status == "PENDING")
        .values(
            status="REJECTED",
            reviewed_by=reviewer.id,
            reviewer_comment=clean_comment,
            reviewed_at=now,
        )
    )
    if claim_result.rowcount != 1:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Approval request was already processed concurrently.",
        )

    action.execution_status = "NOT_EXECUTED"
    sec_ev = (
        db.query(SecurityEvent)
        .filter(SecurityEvent.action_id == action.id)
        .order_by(SecurityEvent.id.desc())
        .first()
    )
    if sec_ev:
        sec_ev.status = "BLOCKED"

    _append_audit(
        db=db,
        action=action,
        event_type="APPROVAL_REJECTED",
        decision="BLOCK",
        details=f"Rejected by {reviewer.username}" + (f": {clean_comment}" if clean_comment else ""),
        execution_status="NOT_EXECUTED",
        user_id=reviewer.id,
    )
    _append_conversation_update(
        db=db,
        conversation_id=approval.conversation_id,
        content=(
            f"Pending action '{action.tool_name}' was rejected by human reviewer"
            + (f" ({clean_comment})." if clean_comment else ".")
        ),
        tool_name=action.tool_name,
        arguments=action.arguments_json,
    )
    db.commit()
    db.refresh(approval)
    db.refresh(action)
    return ApprovalActionOutcomeResponse(
        approval=_to_detail(db, approval, action),
        message=f"Action '{action.tool_name}' rejected permanently.",
    )


def get_approval_history(db: Session, approval_id: int) -> ApprovalHistoryResponse:
    approval = db.get(Approval, approval_id)
    if approval is None or approval.action is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Approval request {approval_id} not found.",
        )

    logs: List[AuditLog] = (
        db.query(AuditLog)
        .filter(AuditLog.action_id == approval.action_id)
        .order_by(AuditLog.created_at.asc(), AuditLog.id.asc())
        .all()
    )
    return ApprovalHistoryResponse(
        approval_id=approval.id,
        action_id=approval.action_id,
        count=len(logs),
        events=[
            ApprovalHistoryEvent(
                id=log.id,
                request_id=log.request_id,
                event_type=log.event_type,
                decision=log.decision,
                risk_level=log.risk_level,
                execution_status=log.execution_status,
                details=log.details,
                user_id=log.user_id,
                created_at=log.created_at,
            )
            for log in logs
        ],
    )
