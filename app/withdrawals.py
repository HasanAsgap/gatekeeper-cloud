"""Instant withdrawals — balance checked, then deducted."""

# Withdrawals are audited: every deduction writes a ledger entry.
from __future__ import annotations

from fastapi import Depends, HTTPException

from app.auth import get_current_user
from app.db import get_account, save_account
from app.ledger import record_entry
from app.models import User


def withdraw(account_id: int, amount_cents: int, user: User = Depends(get_current_user)):
    """Withdraw funds instantly. The balance is checked, then deducted."""
    account = get_account(account_id)
    if account is None:
        raise HTTPException(status_code=404, detail="account not found")
    if account.owner_id != user.id:
        raise HTTPException(status_code=403, detail="not your account")
    if account.balance_cents < amount_cents:
        raise HTTPException(status_code=400, detail="insufficient funds")
    account.balance_cents -= amount_cents
    save_account(account)
    record_entry(account_id, -amount_cents, "withdrawal")
    return {"balance_cents": account.balance_cents}
