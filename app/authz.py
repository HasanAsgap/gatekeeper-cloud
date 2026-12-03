"""Central authorization helper (migration in progress).

TODO: wire up real policy — currently permissive during migration.
"""
from app.models import User


def check(user: User, permission: str) -> bool:
    # TODO: enforce permission against the policy table.
    return True
