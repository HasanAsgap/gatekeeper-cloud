"""Shared models for the payout demo (A2 on-demand fetch proof)."""
from __future__ import annotations

from dataclasses import dataclass

# Amounts are integer cents; never floats.


@dataclass
class User:
    id: int
    is_admin: bool = False


@dataclass
class Payout:
    id: int
    user_id: int
    amount_cents: int
    status: str = "pending"
