"""Tenant data access. One table, one bucket; every key starts with the tenant.

PK = TENANT#<tenant>   SK = PROJECT#<id>        a project
PK = TENANT#<tenant>   SK = USAGE#<yyyy-mm>     metered usage for cost attribution
PK = TENANT#<tenant>   SK = THROTTLE            the tenant's token bucket
s3://<bucket>/tenants/<tenant>/files/<name>     the tenant's files
"""

from __future__ import annotations

import re
import time
import uuid
from datetime import UTC, datetime
from typing import Any

SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]")


def pk(tenant_id: str) -> str:
    return f"TENANT#{tenant_id}"


def prefix(tenant_id: str) -> str:
    return f"tenants/{tenant_id}/"


def safe_filename(name: str) -> str:
    """Keep the last path segment and a conservative character set; never empty, never '..'."""
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    base = SAFE_NAME.sub("_", base).lstrip(".")[:120]
    return base or "file"


class Repository:
    def __init__(self, ddb: Any, s3: Any, table: str, bucket: str, tenant_id: str):
        self.ddb, self.s3, self.table, self.bucket, self.tenant = ddb, s3, table, bucket, tenant_id

    # ---- projects ---------------------------------------------------------------------------------
    def create_project(self, name: str, created_by: str) -> dict[str, str]:
        pid = uuid.uuid4().hex[:12]
        item = {
            "PK": {"S": pk(self.tenant)},
            "SK": {"S": f"PROJECT#{pid}"},
            "name": {"S": name[:200]},
            "created_by": {"S": created_by},
            "created_at": {"S": datetime.now(UTC).isoformat()},
        }
        self.ddb.put_item(TableName=self.table, Item=item, ConditionExpression="attribute_not_exists(SK)")
        return {"id": pid, "name": name[:200], "tenant": self.tenant}

    def get_project(self, pid: str) -> dict[str, str] | None:
        r = self.ddb.get_item(TableName=self.table, Key={"PK": {"S": pk(self.tenant)}, "SK": {"S": f"PROJECT#{pid}"}})
        return _project(r["Item"]) if "Item" in r else None

    def list_projects(self) -> list[dict[str, str]]:
        r = self.ddb.query(
            TableName=self.table,
            KeyConditionExpression="PK = :pk AND begins_with(SK, :p)",
            ExpressionAttributeValues={":pk": {"S": pk(self.tenant)}, ":p": {"S": "PROJECT#"}},
        )
        return [_project(i) for i in r["Items"]]

    def get_many(self, ids: list[str]) -> list[dict[str, str]]:
        if not ids:
            return []
        keys = [{"PK": {"S": pk(self.tenant)}, "SK": {"S": f"PROJECT#{i}"}} for i in ids[:100]]
        r = self.ddb.batch_get_item(RequestItems={self.table: {"Keys": keys}})
        return [_project(i) for i in r["Responses"].get(self.table, [])]

    def delete_project(self, pid: str) -> bool:
        r = self.ddb.delete_item(
            TableName=self.table,
            Key={"PK": {"S": pk(self.tenant)}, "SK": {"S": f"PROJECT#{pid}"}},
            ReturnValues="ALL_OLD",
        )
        return "Attributes" in r

    # ---- files ------------------------------------------------------------------------------------
    def upload_url(self, filename: str) -> dict[str, str]:
        key = f"{prefix(self.tenant)}files/{safe_filename(filename)}"
        url = self.s3.generate_presigned_url("put_object", Params={"Bucket": self.bucket, "Key": key}, ExpiresIn=300)
        return {"key": key, "url": url}

    def put_file(self, filename: str, body: bytes) -> str:
        key = f"{prefix(self.tenant)}files/{safe_filename(filename)}"
        self.s3.put_object(Bucket=self.bucket, Key=key, Body=body, ServerSideEncryption="aws:kms")
        return key

    def get_file(self, key: str) -> bytes:
        return bytes(self.s3.get_object(Bucket=self.bucket, Key=key)["Body"].read())

    def list_files(self) -> list[str]:
        r = self.s3.list_objects_v2(Bucket=self.bucket, Prefix=f"{prefix(self.tenant)}files/")
        return [o["Key"] for o in r.get("Contents", [])]

    # ---- usage (cost attribution) -----------------------------------------------------------------
    def record_usage(self, requests: int = 1, compute_ms: int = 0) -> None:
        month = time.strftime("%Y-%m", time.gmtime())
        self.ddb.update_item(
            TableName=self.table,
            Key={"PK": {"S": pk(self.tenant)}, "SK": {"S": f"USAGE#{month}"}},
            UpdateExpression="ADD requests :r, compute_ms :c",
            ExpressionAttributeValues={":r": {"N": str(requests)}, ":c": {"N": str(compute_ms)}},
        )

    def usage(self) -> list[dict[str, Any]]:
        r = self.ddb.query(
            TableName=self.table,
            KeyConditionExpression="PK = :pk AND begins_with(SK, :p)",
            ExpressionAttributeValues={":pk": {"S": pk(self.tenant)}, ":p": {"S": "USAGE#"}},
        )
        return [
            {
                "month": i["SK"]["S"][6:],
                "requests": int(i["requests"]["N"]),
                "compute_ms": int(i.get("compute_ms", {"N": "0"})["N"]),
            }
            for i in r["Items"]
        ]


def _project(item: dict[str, Any]) -> dict[str, str]:
    return {
        "id": item["SK"]["S"].split("#", 1)[1],
        "name": item["name"]["S"],
        "tenant": item["PK"]["S"].split("#", 1)[1],
    }
