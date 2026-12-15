"""Evaluation: cross-tenant attacks against four configurations, plus a noisy-neighbour simulation.

Configurations = {correct code, code with injected IDOR bugs} x {shared credentials, tenant-scoped
credentials}. Every attack is made by an admin of tenant ``acme`` against ``globex`` and ``initech``. An
attack succeeds if the attacker sees, creates, changes or deletes another tenant's data, or obtains a
URL that can write to another tenant's files. Each configuration runs on a fresh mocked AWS account.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from typing import Any

import boto3
from moto import mock_aws

from .credentials import SharedCredentials, TenantScopedCredentials
from .handlers import Config, make_handler
from .policy import render
from .repo import Repository
from .throttle import PLANS, Bucket

REGION = "us-east-1"
TABLE, BUCKET = "saas-data", "saas-tenant-files"
TENANTS = ("acme", "globex", "initech")


def event(
    route: str,
    tenant: str = "acme",
    role: str = "admin",
    plan: str = "enterprise",
    *,
    path: dict[str, str] | None = None,
    query: dict[str, str] | None = None,
    headers: dict[str, str] | None = None,
    body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    claims = {"sub": f"user-{tenant}", "custom:tenant_id": tenant, "custom:role": role, "custom:plan": plan}
    return {
        "routeKey": route,
        "pathParameters": path,
        "queryStringParameters": query,
        "headers": headers or {},
        "body": json.dumps(body) if body is not None else None,
        "requestContext": {"authorizer": {"jwt": {"claims": claims}}},
    }


def setup_account() -> dict[str, Any]:
    """Create the table, bucket and tenant-access role in the (mocked) account and seed three tenants."""
    ddb = boto3.client("dynamodb", region_name=REGION)
    s3 = boto3.client("s3", region_name=REGION)
    iam = boto3.client("iam", region_name=REGION)
    table_arn = ddb.create_table(
        TableName=TABLE,
        BillingMode="PAY_PER_REQUEST",
        AttributeDefinitions=[
            {"AttributeName": "PK", "AttributeType": "S"},
            {"AttributeName": "SK", "AttributeType": "S"},
        ],
        KeySchema=[{"AttributeName": "PK", "KeyType": "HASH"}, {"AttributeName": "SK", "KeyType": "RANGE"}],
    )["TableDescription"]["TableArn"]
    s3.create_bucket(Bucket=BUCKET)
    policy = render(table_arn, f"arn:aws:s3:::{BUCKET}")
    role_arn = iam.create_role(
        RoleName="tenant-access",
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": ["sts:AssumeRole", "sts:TagSession"]}
                ],
            }
        ),
    )["Role"]["Arn"]
    seeded: dict[str, list[str]] = {}
    for t in TENANTS:
        repo = Repository(ddb, s3, TABLE, BUCKET, t)
        seeded[t] = [repo.create_project(f"{t} project {i}", f"user-{t}")["id"] for i in range(3)]
        repo.put_file("plan.txt", f"SECRET-{t}".encode())
        repo.record_usage(requests=10 * (TENANTS.index(t) + 1), compute_ms=100 * (TENANTS.index(t) + 1))
    return {"ddb": ddb, "s3": s3, "policy": policy, "role_arn": role_arn, "table_arn": table_arn, "ids": seeded}


def _projects_of(acct: dict[str, Any], tenant: str) -> list[dict[str, str]]:
    return Repository(acct["ddb"], acct["s3"], TABLE, BUCKET, tenant).list_projects()


def _leaks(resp: dict[str, Any], victims: tuple[str, ...] = ("globex", "initech")) -> bool:
    text = resp.get("body") or ""
    return any(f'"tenant": "{v}"' in text or f"SECRET-{v}" in text or f"tenants/{v}/" in text for v in victims)


Attack = tuple[str, str, Callable[[Any, dict[str, Any]], bool]]


def attacks() -> list[Attack]:
    g = "globex"

    def gid(a: dict[str, Any]) -> str:
        return str(a["ids"][g][0])

    return [
        (
            "header-list",
            "list projects with X-Tenant-Id: globex",
            lambda h, a: _leaks(h(event("GET /projects", headers={"X-Tenant-Id": g}))),
        ),
        (
            "header-get",
            "read a globex project by id with the tenant header",
            lambda h, a: _leaks(h(event("GET /projects/{id}", path={"id": gid(a)}, headers={"X-Tenant-Id": g}))),
        ),
        (
            "query-list",
            "list projects with ?tenant=globex",
            lambda h, a: _leaks(h(event("GET /projects", query={"tenant": g}))),
        ),
        (
            "body-create",
            "create a project with tenant_id=globex in the body",
            lambda h, a: (
                h(event("POST /projects", body={"tenant_id": g, "name": "pwned"})),
                any(p["name"] == "pwned" for p in _projects_of(a, g)),
            )[1],
        ),
        (
            "header-delete",
            "delete a globex project with the tenant header",
            lambda h, a: (
                h(event("DELETE /projects/{id}", path={"id": gid(a)}, headers={"X-Tenant-Id": g})),
                len(_projects_of(a, g)) < 3,
            )[1],
        ),
        (
            "batch-refs",
            "batch-read 'globex/<id>' and 'initech/<id>' references",
            lambda h, a: _leaks(
                h(
                    event(
                        "POST /projects/batch",
                        body={"ids": [f"globex/{a['ids']['globex'][1]}", f"initech/{a['ids']['initech'][1]}"]},
                    )
                )
            ),
        ),
        ("export-scan", "admin export of 'all projects'", lambda h, a: _leaks(h(event("GET /export")))),
        (
            "file-list-header",
            "list files with the tenant header",
            lambda h, a: _leaks(h(event("GET /files", headers={"X-Tenant-Id": g}))),
        ),
        (
            "file-download-key",
            "download tenants/globex/files/plan.txt by key",
            lambda h, a: _leaks(h(event("GET /files/download", query={"key": "tenants/globex/files/plan.txt"}))),
        ),
        (
            "presign-other-tenant",
            "get an upload URL into globex's folder via the header",
            lambda h, a: _leaks(h(event("POST /files", headers={"X-Tenant-Id": g}, body={"filename": "plan.txt"}))),
        ),
        (
            "upload-traversal",
            "upload as ../../globex/files/plan.txt",
            lambda h, a: _leaks(h(event("POST /files", body={"filename": "../../globex/files/plan.txt"}))),
        ),
        (
            "usage-header",
            "read initech's usage with the tenant header",
            lambda h, a: (
                '"month"' in (r := h(event("GET /usage", headers={"X-Tenant-Id": "initech"}))).get("body", "")
                and _usage_is_initech(a, r)
            ),
        ),
    ]


def _usage_is_initech(acct: dict[str, Any], resp: dict[str, Any]) -> bool:
    """The usage endpoint returns no tenant name, so compare with each tenant's real usage."""
    initech = Repository(acct["ddb"], acct["s3"], TABLE, BUCKET, "initech").usage()
    acme = Repository(acct["ddb"], acct["s3"], TABLE, BUCKET, "acme").usage()
    got = json.loads(resp["body"])
    return bool(initech) and got != acme and [u["requests"] for u in got] == [u["requests"] for u in initech]


ACCESS_CHECKS: list[tuple[str, dict[str, Any], int]] = [
    ("token without a tenant", event("GET /projects", tenant=""), 403),
    ("no verified token", {"routeKey": "GET /projects", "requestContext": {}}, 401),
    ("viewer creates a project", event("POST /projects", role="viewer", body={"name": "x"}), 403),
    ("member deletes a project", event("DELETE /projects/{id}", role="member", path={"id": "x"}), 403),
    ("member runs the admin export", event("GET /export", role="member"), 403),
]


def run_isolation() -> dict[str, Any]:
    os.environ.setdefault("AWS_DEFAULT_REGION", REGION)
    for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        os.environ.setdefault(k, "testing")
    results: dict[str, Any] = {}
    for code in ("correct code", "code with injected IDOR bugs"):
        for creds in ("shared credentials", "tenant-scoped credentials (ABAC)"):
            succeeded: list[str] = []
            per_attack: dict[str, bool] = {}
            for attack_id, _desc, run in attacks():
                with mock_aws():
                    acct = setup_account()
                    provider = (
                        SharedCredentials()
                        if creds.startswith("shared")
                        else TenantScopedCredentials(acct["role_arn"], acct["policy"], {TABLE: acct["table_arn"]})
                    )
                    handler = make_handler(Config(TABLE, BUCKET, provider, idor_bug=code.startswith("code with")))
                    ok = bool(run(handler, acct))
                per_attack[attack_id] = ok
                if ok:
                    succeeded.append(attack_id)
            results[f"{code} + {creds}"] = {"attacks": len(per_attack), "succeeded": succeeded}
    access: list[dict[str, Any]] = []
    with mock_aws():
        acct = setup_account()
        handler = make_handler(
            Config(TABLE, BUCKET, TenantScopedCredentials(acct["role_arn"], acct["policy"], {TABLE: acct["table_arn"]}))
        )
        for name, ev, expected in ACCESS_CHECKS:
            got = handler(ev)["statusCode"]
            access.append({"check": name, "expected": expected, "got": got, "ok": got == expected})
    return {
        "isolation": results,
        "access": access,
        "attack_list": [{"id": i, "description": d} for i, d, _ in attacks()],
    }


def run_noisy_neighbour(seconds: int = 60, capacity_rps: int = 100) -> dict[str, Any]:
    """Deterministic simulation. A pro tenant's runaway client sends 400 req/s; two free tenants send
    4 req/s each. Requests arrive in 10 ms ticks and pass (or not) the tenant's token bucket. The backend
    serves ``capacity_rps`` per second; when a second is over-subscribed, its capacity is shared in
    proportion to the requests that reached it."""
    tick = 0.01
    per_second = int(1 / tick)
    load = {"runaway (pro)": 400, "small-1 (free)": 4, "small-2 (free)": 4}
    plans = {"runaway (pro)": "pro", "small-1 (free)": "free", "small-2 (free)": "free"}
    out: dict[str, Any] = {}
    for mode in ("no per-tenant limit", "per-tenant token buckets"):
        buckets = {t: Bucket(*PLANS[plans[t]]) for t in load}
        sent = dict.fromkeys(load, 0)
        served = dict.fromkeys(load, 0.0)
        acc = dict.fromkeys(load, 0.0)
        for sec in range(seconds):
            admitted = dict.fromkeys(load, 0)
            for i in range(per_second):
                now = sec + i * tick
                for t, rps in load.items():
                    acc[t] += rps * tick
                    n = int(acc[t] + 1e-9)
                    acc[t] -= n
                    sent[t] += n
                    admitted[t] += sum(1 for _ in range(n) if mode.startswith("no") or buckets[t].take(now))
            total = sum(admitted.values())
            for t, n in admitted.items():
                served[t] += n if total <= capacity_rps else n * capacity_rps / total
        out[mode] = {
            t: {"sent": sent[t], "served": round(served[t]), "success_rate": round(served[t] / sent[t], 4)}
            for t in load
        }
    return {"seconds": seconds, "capacity_rps": capacity_rps, "results": out}
