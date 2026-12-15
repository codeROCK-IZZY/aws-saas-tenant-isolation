"""Lambda entry point: wires the handler from environment variables (set by Terraform)."""

from __future__ import annotations

import os
from typing import Any

from .credentials import TenantScopedCredentials
from .handlers import Config, make_handler
from .policy import render
from .throttle import DynamoThrottle

_TABLE = os.environ.get("TABLE_NAME", "")
_handler: Any = None


def _build() -> Any:
    table_arn = os.environ["TABLE_ARN"]
    bucket = os.environ["BUCKET_NAME"]
    creds = TenantScopedCredentials(
        role_arn=os.environ["TENANT_ROLE_ARN"],
        policy=render(table_arn, f"arn:aws:s3:::{bucket}"),
        table_arns={_TABLE: table_arn},
        enforce_locally=os.environ.get("ENFORCE_LOCALLY", "false") == "true",
    )
    return make_handler(Config(_TABLE, bucket, creds, throttle=DynamoThrottle(_TABLE)))


def handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    global _handler
    if _handler is None:
        _handler = _build()
    result: dict[str, Any] = _handler(event, context)
    return result
