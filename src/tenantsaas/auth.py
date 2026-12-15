"""Identity from the API Gateway JWT authorizer.

API Gateway (HTTP API, JWT authorizer bound to the Cognito user pool) verifies the token's signature,
issuer, audience and expiry before Lambda runs. The handler then reads the verified claims. The tenant,
role and plan are Cognito custom attributes that users cannot change (``mutable = false`` in Terraform),
so a user cannot move themselves to another tenant.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Literal

Role = Literal["viewer", "member", "admin"]
Plan = Literal["free", "pro", "enterprise"]
TENANT_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,39}$")


class Unauthorized(Exception):
    """No usable identity: 401."""


class Forbidden(Exception):
    """Identity present but not allowed: 403."""


@dataclass(frozen=True)
class Identity:
    user: str
    tenant_id: str
    role: Role
    plan: Plan


def identity_from_event(event: dict[str, Any]) -> Identity:
    try:
        claims = event["requestContext"]["authorizer"]["jwt"]["claims"]
    except (KeyError, TypeError) as e:
        raise Unauthorized("no verified token") from e
    tenant = str(claims.get("custom:tenant_id", ""))
    role = str(claims.get("custom:role", ""))
    plan = str(claims.get("custom:plan", "free"))
    if not TENANT_RE.fullmatch(tenant):
        raise Forbidden("token has no valid tenant")
    if role not in ("viewer", "member", "admin"):
        raise Forbidden("token has no valid role")
    if plan not in ("free", "pro", "enterprise"):
        raise Forbidden("token has no valid plan")
    return Identity(user=str(claims.get("sub", "")), tenant_id=tenant, role=role, plan=plan)  # type: ignore[arg-type]


# Which roles may call which method. Tenant isolation is separate and does not depend on roles.
ALLOWED: dict[str, tuple[Role, ...]] = {
    "GET": ("viewer", "member", "admin"),
    "POST": ("member", "admin"),
    "DELETE": ("admin",),
}


def authorize(identity: Identity, method: str, admin_only: bool = False) -> None:
    if admin_only and identity.role != "admin":
        raise Forbidden("admin only")
    if identity.role not in ALLOWED.get(method, ()):
        raise Forbidden(f"{identity.role} may not {method}")
