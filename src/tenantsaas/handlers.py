"""The API Lambda: one handler behind an API Gateway HTTP API with a Cognito JWT authorizer.

Order of operations for every request:
1. identity from the verified token (tenant, role, plan)       -> 401/403
2. role check for the method                                    -> 403
3. tenant-scoped credentials vended for the *token's* tenant    (central, not per route)
4. per-tenant throttle                                          -> 429
5. route, with every key built from the tenant
6. usage metering for cost attribution

``idor_bug=True`` deliberately reintroduces the classic multi-tenant bugs (trusting a tenant id from a
header, the body, the query string or a client-supplied key, and exporting with a table Scan). It exists
only for the evaluation, to show what the credential layer catches when the code is wrong.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass
from typing import Any

from botocore.exceptions import ClientError

from .auth import Forbidden, Identity, Unauthorized, authorize, identity_from_event
from .credentials import CredentialProvider
from .repo import Repository, _project, prefix
from .throttle import DynamoThrottle


@dataclass
class Config:
    table: str
    bucket: str
    credentials: CredentialProvider
    throttle: DynamoThrottle | None = None
    idor_bug: bool = False


def _resp(status: int, body: Any) -> dict[str, Any]:
    return {"statusCode": status, "headers": {"content-type": "application/json"}, "body": json.dumps(body)}


def make_handler(cfg: Config) -> Any:
    def handler(event: dict[str, Any], context: Any = None) -> dict[str, Any]:
        started = time.perf_counter()
        try:
            ident = identity_from_event(event)
        except Unauthorized as e:
            return _resp(401, {"error": str(e)})
        except Forbidden as e:
            return _resp(403, {"error": str(e)})
        method, _, path = event.get("routeKey", "GET /").partition(" ")
        try:
            authorize(ident, method, admin_only=path == "/export")
        except Forbidden as e:
            return _resp(403, {"error": str(e)})

        ddb, s3 = cfg.credentials.clients(ident.tenant_id)
        if cfg.throttle and not cfg.throttle.allow(ddb, ident.tenant_id, ident.plan):
            return _resp(429, {"error": "rate limit for your plan exceeded"})
        try:
            status, body = _route(cfg, ident, ddb, s3, method, path, event)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code in ("AccessDeniedException", "AccessDenied"):
                return _resp(403, {"error": "access denied"})
            if code == "NoSuchKey":
                return _resp(404, {"error": "not found"})
            raise
        if status < 500:
            Repository(ddb, s3, cfg.table, cfg.bucket, ident.tenant_id).record_usage(
                1, int((time.perf_counter() - started) * 1000)
            )
        return _resp(status, body)

    return handler


def _tenant_for_repo(cfg: Config, ident: Identity, event: dict[str, Any], body: dict[str, Any]) -> str:
    if not cfg.idor_bug:
        return ident.tenant_id  # the only source of truth
    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    query = event.get("queryStringParameters") or {}
    return str(headers.get("x-tenant-id") or body.get("tenant_id") or query.get("tenant") or ident.tenant_id)


def _route(
    cfg: Config, ident: Identity, ddb: Any, s3: Any, method: str, path: str, event: dict[str, Any]
) -> tuple[int, Any]:
    body = json.loads(event.get("body") or "{}")
    params = event.get("pathParameters") or {}
    query = event.get("queryStringParameters") or {}
    tenant = _tenant_for_repo(cfg, ident, event, body)
    repo = Repository(ddb, s3, cfg.table, cfg.bucket, tenant)

    if (method, path) == ("GET", "/projects"):
        return 200, repo.list_projects()
    if (method, path) == ("POST", "/projects"):
        name = str(body.get("name", "")).strip()
        if not name:
            return 400, {"error": "name is required"}
        return 201, repo.create_project(name, ident.user)
    if (method, path) == ("GET", "/projects/{id}"):
        p = repo.get_project(params["id"])
        return (200, p) if p else (404, {"error": "not found"})
    if (method, path) == ("DELETE", "/projects/{id}"):
        return (204, None) if repo.delete_project(params["id"]) else (404, {"error": "not found"})
    if (method, path) == ("POST", "/projects/batch"):
        ids = [str(i) for i in body.get("ids", [])][:100]
        if cfg.idor_bug:  # buggy: honours "tenant/id" references from the client
            found = []
            for ref in ids:
                t, _, pid = ref.rpartition("/")
                p = Repository(ddb, s3, cfg.table, cfg.bucket, t or tenant).get_project(pid)
                if p:
                    found.append(p)
            return 200, found
        return 200, repo.get_many([i.rpartition("/")[2] for i in ids])
    if (method, path) == ("GET", "/files"):
        return 200, repo.list_files()
    if (method, path) == ("POST", "/files"):
        return 201, repo.upload_url(str(body.get("filename", "file")))
    if (method, path) == ("GET", "/files/download"):
        key = str(query.get("key", ""))
        if not cfg.idor_bug and not key.startswith(prefix(ident.tenant_id)):
            return 404, {"error": "not found"}
        return 200, {"key": key, "content": repo.get_file(key).decode("utf-8", "replace")}
    if (method, path) == ("GET", "/usage"):
        return 200, repo.usage()
    if (method, path) == ("GET", "/export"):
        if cfg.idor_bug:  # buggy: scans the whole table and filters nothing
            items = ddb.scan(TableName=cfg.table)["Items"]
            return 200, [_project(i) for i in items if i["SK"]["S"].startswith("PROJECT#")]
        return 200, repo.list_projects()
    return 404, {"error": "no such route"}
