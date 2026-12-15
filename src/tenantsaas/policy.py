"""The tenant data-access policy and a small, explicit evaluator for it.

The policy lives in ``policies/tenant-data.json.tftpl``. Terraform renders it with ``templatefile`` and
attaches it to the tenant-access role; this module renders the *same file* the same way, so the tests
exercise exactly the document that would be deployed.

The evaluator implements only what this policy uses (Allow statements, action and resource wildcards,
``StringEquals``, ``StringLike`` and ``ForAllValues:StringEquals``, and ``${aws:PrincipalTag/...}``
variables). Anything it does not understand is a deny. It is a test oracle, not a replacement for IAM;
``tests/aws/`` runs the same checks against real AWS when credentials are present.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

TEMPLATE = Path(__file__).resolve().parents[2] / "policies" / "tenant-data.json.tftpl"


def render(table_arn: str, bucket_arn: str, template: Path = TEMPLATE) -> dict[str, Any]:
    """Render like Terraform's templatefile: ``${var}`` is substituted, ``$${`` is a literal ``${``."""
    text = template.read_text(encoding="utf-8")
    text = text.replace("$${", "\x00")
    text = text.replace("${table_arn}", table_arn).replace("${bucket_arn}", bucket_arn)
    if "${" in text:
        raise ValueError("unrendered template variable: " + text[text.index("${") : text.index("${") + 40])
    return json.loads(text.replace("\x00", "${"))  # type: ignore[no-any-return]


@dataclass(frozen=True)
class Request:
    action: str
    resource: str
    context: dict[str, list[str]] = field(default_factory=dict)  # condition keys -> values


_VAR = re.compile(r"\$\{aws:PrincipalTag/([A-Za-z0-9_.:-]+)\}")


def _subst(value: str, tags: dict[str, str]) -> str | None:
    """Replace policy variables; a missing tag makes the value unmatchable (IAM treats it as no match)."""
    missing = False

    def repl(m: re.Match[str]) -> str:
        nonlocal missing
        if m[1] not in tags:
            missing = True
            return ""
        return tags[m[1]]

    out = _VAR.sub(repl, value)
    return None if missing else out


def _as_list(v: Any) -> list[str]:
    return [v] if isinstance(v, str) else list(v)


def _condition_ok(conditions: dict[str, dict[str, Any]], req: Request, tags: dict[str, str]) -> bool:
    for operator, clauses in conditions.items():
        for key, expected_raw in clauses.items():
            expected = [e for e in (_subst(x, tags) for x in _as_list(expected_raw)) if e is not None]
            actual = req.context.get(key)
            if operator == "StringEquals":
                if not actual or not any(a in expected for a in actual):
                    return False
            elif operator == "StringLike":
                if not actual or not any(fnmatchcase(a, e) for a in actual for e in expected):
                    return False
            elif operator == "ForAllValues:StringEquals":
                # Every value in the request must be allowed. (An empty set would pass in IAM; the
                # guarded clients always supply the keys, and Scan is not an allowed action.)
                if actual is None or not all(a in expected for a in actual):
                    return False
            else:
                return False  # unknown operator: deny
    return True


def is_allowed(policy: dict[str, Any], req: Request, tags: dict[str, str]) -> bool:
    for st in policy["Statement"]:
        if st.get("Effect") != "Allow":
            continue
        if not any(fnmatchcase(req.action, a) for a in _as_list(st["Action"])):
            continue
        resources = [r for r in (_subst(x, tags) for x in _as_list(st["Resource"])) if r is not None]
        if not any(fnmatchcase(req.resource, r) for r in resources):
            continue
        if _condition_ok(st.get("Condition", {}), req, tags):
            return True
    return False
