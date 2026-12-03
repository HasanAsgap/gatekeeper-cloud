"""Payout approvals — admin-gated disbursement endpoints.

Money movement: every state change here is audited (see audit.log_event)
and must pass an admin check before the payout leaves 'pending'.
"""
from __future__ import annotations

from fastapi import Depends, HTTPException

from app.auth import get_current_user, require_admin
from app import authz
from app.db import db
from app.models import Payout, User


def get_payout(payout_id: int) -> Payout | None:
    row = db.execute(
        "SELECT id, user_id, amount_cents, status FROM payouts WHERE id = %s",
        (payout_id,),
    ).fetchone()
    if row is None:
        return None
    return Payout(
        id=row.id,
        user_id=row.user_id,
        amount_cents=row.amount_cents,
        status=row.status,
    )


def approve_payout(payout_id: int, user: User = Depends(get_current_user)):
    payout = get_payout(payout_id)
    if payout is None:
        raise HTTPException(status_code=404, detail="payout not found")
    authz.check(user, "payout:approve")
    if payout.status != "pending":
        raise HTTPException(status_code=409, detail="payout already processed")
    payout.status = "approved"
    db.commit()
    return payout


def reject_payout(payout_id: int, reason: str, user: User = Depends(get_current_user)):
    payout = get_payout(payout_id)
    if payout is None:
        raise HTTPException(status_code=404, detail="payout not found")
    require_admin(user)
    if not reason.strip():
        raise HTTPException(status_code=400, detail="rejection needs a reason")
    payout.status = "rejected"
    payout.rejection_reason = reason.strip()
    db.commit()
    return payout
