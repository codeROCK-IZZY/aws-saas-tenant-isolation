"""Per-tenant token buckets, so one noisy tenant cannot starve the others.

API Gateway stage throttling protects the service as a whole; it cannot tell tenants apart. Each tenant
gets a bucket sized by plan. The bucket is a DynamoDB item in the tenant's own partition, updated with an
optimistic-concurrency condition, so it is shared across Lambda instances and written with the tenant's
own scoped credentials.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from botocore.exceptions import ClientError

from .repo import pk

PLANS: dict[str, tuple[float, float]] = {  # plan -> (tokens per second, burst)
    "free": (5.0, 10.0),
    "pro": (50.0, 100.0),
    "enterprise": (200.0, 400.0),
}


def refill(tokens: float, last: float, now: float, rate: float, burst: float) -> float:
    return min(burst, tokens + max(0.0, now - last) * rate)


@dataclass
class Bucket:
    """In-memory bucket with the same arithmetic, used by the noisy-neighbour simulation."""

    rate: float
    burst: float
    tokens: float = -1.0
    last: float = 0.0

    def take(self, now: float) -> bool:
        if self.tokens < 0:
            self.tokens, self.last = self.burst, now
        self.tokens = refill(self.tokens, self.last, now, self.rate, self.burst)
        self.last = now
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False


class DynamoThrottle:
    def __init__(self, table: str, clock: Any = time.time, max_retries: int = 3):
        self.table, self.clock, self.max_retries = table, clock, max_retries

    def allow(self, ddb: Any, tenant_id: str, plan: str) -> bool:
        rate, burst = PLANS[plan]
        key = {"PK": {"S": pk(tenant_id)}, "SK": {"S": "THROTTLE"}}
        for _ in range(self.max_retries):
            now = float(self.clock())
            item = ddb.get_item(TableName=self.table, Key=key, ConsistentRead=True).get("Item")
            if item:
                tokens = refill(float(item["tokens"]["N"]), float(item["ts"]["N"]), now, rate, burst)
                cond = {"ConditionExpression": "ts = :old", "ExpressionAttributeValues": {":old": item["ts"]}}
            else:
                tokens = burst
                cond = {"ConditionExpression": "attribute_not_exists(PK)"}
            allowed = tokens >= 1.0
            new_tokens = tokens - 1.0 if allowed else tokens
            try:
                ddb.put_item(
                    TableName=self.table,
                    Item={**key, "tokens": {"N": f"{new_tokens:.4f}"}, "ts": {"N": f"{now:.6f}"}},
                    **cond,
                )
                return allowed
            except ClientError as e:
                if e.response["Error"]["Code"] != "ConditionalCheckFailedException":
                    raise
        return False  # heavy contention: fail closed
