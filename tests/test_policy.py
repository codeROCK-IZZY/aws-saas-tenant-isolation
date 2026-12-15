import json

from tenantsaas.policy import TEMPLATE, Request, is_allowed, render

TABLE = "arn:aws:dynamodb:us-east-1:111122223333:table/saas-data"
BUCKET = "arn:aws:s3:::files"
P = render(TABLE, BUCKET)
ACME = {"tenant_id": "acme"}


def ddb(action: str, *keys: str) -> Request:
    return Request(f"dynamodb:{action}", TABLE, {"dynamodb:LeadingKeys": list(keys)})


def test_render_keeps_policy_variables_literal() -> None:
    text = json.dumps(P)
    assert "TENANT#${aws:PrincipalTag/tenant_id}" in text
    assert "$${" not in text
    assert TABLE in text


def test_template_is_what_terraform_reads() -> None:
    iam = (TEMPLATE.parents[1] / "infra" / "iam.tf").read_text()
    assert "templatefile" in iam
    assert TEMPLATE.name in iam


def test_own_partition_allowed() -> None:
    assert is_allowed(P, ddb("GetItem", "TENANT#acme"), ACME)
    assert is_allowed(P, ddb("Query", "TENANT#acme"), ACME)


def test_other_partition_denied() -> None:
    assert not is_allowed(P, ddb("GetItem", "TENANT#globex"), ACME)
    assert not is_allowed(P, ddb("BatchGetItem", "TENANT#acme", "TENANT#globex"), ACME)


def test_scan_and_unknown_actions_denied() -> None:
    assert not is_allowed(P, ddb("Scan"), ACME)
    assert not is_allowed(P, ddb("DeleteTable", "TENANT#acme"), ACME)


def test_missing_session_tag_denies_everything() -> None:
    assert not is_allowed(P, ddb("GetItem", "TENANT#acme"), {})
    assert not is_allowed(P, ddb("GetItem", "TENANT#"), {})


def test_s3_prefix_rules() -> None:
    assert is_allowed(P, Request("s3:GetObject", f"{BUCKET}/tenants/acme/files/a.txt"), ACME)
    assert not is_allowed(P, Request("s3:GetObject", f"{BUCKET}/tenants/globex/files/a.txt"), ACME)
    assert not is_allowed(P, Request("s3:GetObject", f"{BUCKET}/tenants/acme-evil/x"), ACME)
    assert is_allowed(P, Request("s3:ListBucket", BUCKET, {"s3:prefix": ["tenants/acme/files/"]}), ACME)
    assert not is_allowed(P, Request("s3:ListBucket", BUCKET, {"s3:prefix": ["tenants/"]}), ACME)
    assert not is_allowed(P, Request("s3:ListBucket", BUCKET, {}), ACME)


def test_other_table_denied() -> None:
    other = Request(
        "dynamodb:GetItem", TABLE.replace("saas-data", "billing"), {"dynamodb:LeadingKeys": ["TENANT#acme"]}
    )
    assert not is_allowed(P, other, ACME)
