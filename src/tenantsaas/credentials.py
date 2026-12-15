"""Where the data clients come from: the heart of the isolation design.

``TenantScopedCredentials`` is the "token vending machine" pattern. For every request the Lambda assumes
the tenant-access role with a session tag ``tenant_id=<tenant from the verified token>``. The role's
policy (policies/tenant-data.json.tftpl) only allows DynamoDB items whose partition key is
``TENANT#<that tag>`` and S3 objects under ``tenants/<that tag>/``. The Lambda's own role has no data
permissions at all, so code that asks for another tenant's data is refused by AWS, not by our code.

Offline (moto does not enforce IAM conditions), the returned clients are wrapped in ``Guarded*`` objects
that evaluate the same rendered policy before each call. Against real AWS, set ``enforce_locally=False``.

``SharedCredentials`` is the common anti-pattern, kept for the evaluation: one set of credentials that
can read every tenant, so isolation depends entirely on the application code being bug-free.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Protocol

import boto3
from botocore.exceptions import ClientError

from .policy import Request, is_allowed


def _denied(op: str, why: str) -> ClientError:
    return ClientError({"Error": {"Code": "AccessDeniedException", "Message": f"{why}"}}, op)


class GuardedDynamoDB:
    """A DynamoDB client that enforces the tenant policy. Unknown operations are denied."""

    def __init__(self, client: Any, policy: dict[str, Any], tags: dict[str, str], table_arns: dict[str, str]):
        self._c, self._policy, self._tags, self._arns = client, policy, tags, table_arns

    def _check(self, op: str, action: str, table: str, leading_keys: list[str]) -> None:
        req = Request(
            action, self._arns.get(table, f"arn:aws:dynamodb:::table/{table}"), {"dynamodb:LeadingKeys": leading_keys}
        )
        if not is_allowed(self._policy, req, self._tags):
            raise _denied(op, f"{action} on {leading_keys or 'the whole table'} is not allowed for this tenant")

    @staticmethod
    def _pk(key: dict[str, Any]) -> str:
        return str(key["PK"]["S"])

    def get_item(self, **kw: Any) -> Any:
        self._check("GetItem", "dynamodb:GetItem", kw["TableName"], [self._pk(kw["Key"])])
        return self._c.get_item(**kw)

    def put_item(self, **kw: Any) -> Any:
        self._check("PutItem", "dynamodb:PutItem", kw["TableName"], [self._pk(kw["Item"])])
        return self._c.put_item(**kw)

    def update_item(self, **kw: Any) -> Any:
        self._check("UpdateItem", "dynamodb:UpdateItem", kw["TableName"], [self._pk(kw["Key"])])
        return self._c.update_item(**kw)

    def delete_item(self, **kw: Any) -> Any:
        self._check("DeleteItem", "dynamodb:DeleteItem", kw["TableName"], [self._pk(kw["Key"])])
        return self._c.delete_item(**kw)

    def query(self, **kw: Any) -> Any:
        m = re.search(r"\bPK\s*=\s*(:\w+)", kw.get("KeyConditionExpression", ""))
        pk = [str(kw["ExpressionAttributeValues"][m[1]]["S"])] if m else []
        self._check("Query", "dynamodb:Query", kw["TableName"], pk)
        return self._c.query(**kw)

    def batch_get_item(self, **kw: Any) -> Any:
        for table, spec in kw["RequestItems"].items():
            self._check("BatchGetItem", "dynamodb:BatchGetItem", table, [self._pk(k) for k in spec["Keys"]])
        return self._c.batch_get_item(**kw)

    def scan(self, **kw: Any) -> Any:
        self._check("Scan", "dynamodb:Scan", kw["TableName"], [])
        return self._c.scan(**kw)

    def __getattr__(self, name: str) -> Any:
        raise _denied(name, f"{name} is not allowed for tenant credentials")


class GuardedS3:
    def __init__(self, client: Any, policy: dict[str, Any], tags: dict[str, str]):
        self._c, self._policy, self._tags = client, policy, tags

    def _check(self, op: str, action: str, resource: str, context: dict[str, list[str]] | None = None) -> None:
        if not is_allowed(self._policy, Request(action, resource, context or {}), self._tags):
            raise _denied(op, f"{action} on {resource} is not allowed for this tenant")

    def put_object(self, **kw: Any) -> Any:
        self._check("PutObject", "s3:PutObject", f"arn:aws:s3:::{kw['Bucket']}/{kw['Key']}")
        return self._c.put_object(**kw)

    def get_object(self, **kw: Any) -> Any:
        self._check("GetObject", "s3:GetObject", f"arn:aws:s3:::{kw['Bucket']}/{kw['Key']}")
        return self._c.get_object(**kw)

    def delete_object(self, **kw: Any) -> Any:
        self._check("DeleteObject", "s3:DeleteObject", f"arn:aws:s3:::{kw['Bucket']}/{kw['Key']}")
        return self._c.delete_object(**kw)

    def list_objects_v2(self, **kw: Any) -> Any:
        self._check(
            "ListObjectsV2", "s3:ListBucket", f"arn:aws:s3:::{kw['Bucket']}", {"s3:prefix": [kw.get("Prefix", "")]}
        )
        return self._c.list_objects_v2(**kw)

    def generate_presigned_url(self, ClientMethod: str, Params: dict[str, Any], **kw: Any) -> Any:
        action = {"put_object": "s3:PutObject", "get_object": "s3:GetObject"}.get(ClientMethod, "s3:Unknown")
        # A presigned URL carries the signer's permissions; IAM checks them when the URL is used.
        self._check("PresignedUrl", action, f"arn:aws:s3:::{Params['Bucket']}/{Params['Key']}")
        return self._c.generate_presigned_url(ClientMethod, Params=Params, **kw)

    def __getattr__(self, name: str) -> Any:
        raise _denied(name, f"{name} is not allowed for tenant credentials")


class CredentialProvider(Protocol):
    def clients(self, tenant_id: str) -> tuple[Any, Any]: ...


@dataclass
class SharedCredentials:
    """Anti-pattern for comparison: the same all-tenant clients for everyone."""

    region: str = "us-east-1"

    def clients(self, tenant_id: str) -> tuple[Any, Any]:
        return boto3.client("dynamodb", region_name=self.region), boto3.client("s3", region_name=self.region)


@dataclass
class TenantScopedCredentials:
    role_arn: str
    policy: dict[str, Any]
    table_arns: dict[str, str]
    region: str = "us-east-1"
    enforce_locally: bool = True

    def clients(self, tenant_id: str) -> tuple[Any, Any]:
        sts = boto3.client("sts", region_name=self.region)
        creds = sts.assume_role(
            RoleArn=self.role_arn,
            RoleSessionName=f"tenant-{tenant_id}"[:64],
            Tags=[{"Key": "tenant_id", "Value": tenant_id}],
            DurationSeconds=900,
        )["Credentials"]
        session = boto3.session.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name=self.region,
        )
        ddb, s3 = session.client("dynamodb"), session.client("s3")
        if not self.enforce_locally:
            return ddb, s3
        tags = {"tenant_id": tenant_id}
        return GuardedDynamoDB(ddb, self.policy, tags, self.table_arns), GuardedS3(s3, self.policy, tags)
