import json
from typing import Any

from tenantsaas.credentials import SharedCredentials, TenantScopedCredentials
from tenantsaas.evaluate import ACCESS_CHECKS, BUCKET, TABLE, event
from tenantsaas.handlers import Config, make_handler
from tenantsaas.throttle import DynamoThrottle


def scoped(acct: dict[str, Any]) -> TenantScopedCredentials:
    return TenantScopedCredentials(acct["role_arn"], acct["policy"], {TABLE: acct["table_arn"]})


def body(r: dict[str, Any]) -> Any:
    return json.loads(r["body"])


def test_crud_inside_one_tenant(acct: dict[str, Any]) -> None:
    h = make_handler(Config(TABLE, BUCKET, scoped(acct)))
    created = body(h(event("POST /projects", body={"name": "Roadmap"})))
    assert created["tenant"] == "acme"
    assert body(h(event("GET /projects/{id}", path={"id": created["id"]})))["name"] == "Roadmap"
    assert len(body(h(event("GET /projects")))) == 4
    assert h(event("DELETE /projects/{id}", path={"id": created["id"]}))["statusCode"] == 204
    assert h(event("GET /projects/{id}", path={"id": created["id"]}))["statusCode"] == 404


def test_files_stay_under_the_tenant_prefix(acct: dict[str, Any]) -> None:
    h = make_handler(Config(TABLE, BUCKET, scoped(acct)))
    up = body(h(event("POST /files", body={"filename": "../../globex/x.pdf"})))
    assert up["key"] == "tenants/acme/files/x.pdf"
    assert body(h(event("GET /files"))) == ["tenants/acme/files/plan.txt"]
    got = body(h(event("GET /files/download", query={"key": "tenants/acme/files/plan.txt"})))
    assert got["content"] == "SECRET-acme"


def test_correct_code_ignores_client_supplied_tenants(acct: dict[str, Any]) -> None:
    h = make_handler(Config(TABLE, BUCKET, SharedCredentials()))
    r = body(h(event("GET /projects", headers={"X-Tenant-Id": "globex"}, query={"tenant": "globex"})))
    assert {p["tenant"] for p in r} == {"acme"}


def test_scoped_credentials_stop_buggy_code(acct: dict[str, Any]) -> None:
    h = make_handler(Config(TABLE, BUCKET, scoped(acct), idor_bug=True))
    assert h(event("GET /projects", headers={"X-Tenant-Id": "globex"}))["statusCode"] == 403
    assert h(event("GET /export"))["statusCode"] == 403  # the buggy Scan is refused
    leaked = h(event("GET /files/download", query={"key": "tenants/globex/files/plan.txt"}))
    assert leaked["statusCode"] == 403
    assert "SECRET" not in leaked["body"]


def test_buggy_code_with_shared_credentials_does_leak(acct: dict[str, Any]) -> None:
    h = make_handler(Config(TABLE, BUCKET, SharedCredentials(), idor_bug=True))
    r = body(h(event("GET /projects", headers={"X-Tenant-Id": "globex"})))
    assert {p["tenant"] for p in r} == {"globex"}


def test_usage_is_metered_per_tenant(acct: dict[str, Any]) -> None:
    h = make_handler(Config(TABLE, BUCKET, scoped(acct)))
    for _ in range(3):
        h(event("GET /projects"))
    usage = body(h(event("GET /usage")))
    assert usage[0]["requests"] == 10 + 3  # 10 seeded, then three calls; the usage call records after reading


def test_per_tenant_throttle(acct: dict[str, Any]) -> None:
    clock = [1000.0]
    h = make_handler(Config(TABLE, BUCKET, scoped(acct), throttle=DynamoThrottle(TABLE, clock=lambda: clock[0])))
    codes = [h(event("GET /projects", plan="free"))["statusCode"] for _ in range(12)]
    assert codes.count(200) == 10  # the free plan's burst
    assert codes[-1] == 429
    other = [h(event("GET /projects", tenant="globex", plan="free"))["statusCode"] for _ in range(3)]
    assert other == [200, 200, 200]  # globex has its own bucket
    clock[0] += 1.0  # 5 tokens per second
    assert [h(event("GET /projects", plan="free"))["statusCode"] for _ in range(6)].count(200) == 5


def test_identity_and_roles(acct: dict[str, Any]) -> None:
    h = make_handler(Config(TABLE, BUCKET, scoped(acct)))
    for _name, ev, expected in ACCESS_CHECKS:
        assert h(ev)["statusCode"] == expected
