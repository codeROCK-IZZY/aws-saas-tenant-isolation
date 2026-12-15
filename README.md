# AWS SaaS Tenant Isolation

A multi-tenant SaaS backend on AWS where **one customer cannot reach another customer's data even when
the application code has a bug**. Every request runs with credentials that AWS itself limits to the
caller's tenant, so a missing `WHERE tenant_id = ?` produces an access-denied error, not a data breach.

[![CI](https://github.com/codeROCK-IZZY/aws-saas-tenant-isolation/actions/workflows/ci.yml/badge.svg)](https://github.com/codeROCK-IZZY/aws-saas-tenant-isolation/actions/workflows/ci.yml)

**Stack:** AWS (Cognito, API Gateway HTTP API with JWT authorizer, Lambda on arm64, DynamoDB, S3, KMS,
STS session tags / ABAC, CloudWatch, X-Ray) · Terraform with `terraform test` on mocked providers ·
Python 3.12+ · boto3 · moto · pytest · ruff · mypy (strict) · GitHub Actions

## The problem

Most SaaS products keep all customers in shared tables (the "pool" model) because it is cheap and simple
to run. Isolation then depends on every query, in every endpoint, written by every engineer, remembering
the tenant filter. The usual failure is an insecure direct object reference (IDOR): one endpoint that
trusts a tenant id from a header, the URL or the request body. These bugs show up again and again in real
breach reports, and a code review checklist does not prevent them.

## The design

```mermaid
flowchart LR
    U[User] -->|Cognito JWT| G[API Gateway<br/>JWT authorizer verifies<br/>signature, issuer, audience]
    G --> L[Lambda<br/>role has NO data permissions]
    L -->|sts:AssumeRole + TagSession<br/>tenant_id = claim from verified token| T[Tenant-access role]
    T -->|"dynamodb:LeadingKeys = TENANT#${aws:PrincipalTag/tenant_id}"| D[(DynamoDB<br/>one table, all tenants)]
    T -->|"s3 prefix tenants/${aws:PrincipalTag/tenant_id}/"| S[(S3<br/>one bucket, all tenants)]
```

1. **Identity comes only from the verified token.** `custom:tenant_id` is an immutable Cognito attribute
   that users cannot write; accounts are created by onboarding, not by self sign-up.
2. **The function's own role cannot touch data.** Its only permission is `sts:AssumeRole` +
   `sts:TagSession` on one role (a Terraform test enforces this).
3. **Per-request tenant credentials (the "token vending machine" pattern).** The function assumes the
   tenant-access role with the session tag `tenant_id=<tenant from the token>`. That role's policy uses
   attribute-based access control: DynamoDB items only where the partition key is `TENANT#<tag>`
   (`dynamodb:LeadingKeys`), S3 objects only under `tenants/<tag>/`, and no `Scan`.
4. **Code isolation is still there.** Every key is built from the token's tenant; downloads are
   checked against the tenant prefix; filenames are sanitised. The credential layer is the safety net.
5. **Noisy-neighbour protection.** API Gateway throttles the whole API; a per-tenant token bucket
   (sized by plan, stored in the tenant's own partition, updated with optimistic concurrency) stops one
   tenant from using up everyone's capacity.
6. **Cost attribution.** Each request adds to a per-tenant, per-month usage item, so cost can be
   charged back by tenant.

**One policy, two consumers.** [`policies/tenant-data.json.tftpl`](policies/tenant-data.json.tftpl) is
rendered by Terraform's `templatefile` for deployment, and by the same rules in Python for the tests.
The tests therefore check the exact document that would be deployed.

## Results

From `tenantsaas eval` ([full report](eval/reports/evaluation.md)). Twelve cross-tenant attacks
(header, query and body overrides, IDOR by id, batch reads with foreign references, a "Scan everything"
export, file listing, download and presigned-upload abuse, path traversal, reading another tenant's
usage). Each one runs on a fresh mocked AWS account:

| | shared credentials | tenant-scoped credentials |
|---|---|---|
| correct code | 0 / 12 | 0 / 12 |
| **code with injected IDOR bugs** | **11 / 12 leak** | **0 / 12** |

The bottom row is the point of the project. Five classic multi-tenant bugs were deliberately put into
the handler (behind a flag used only by the evaluation). With ordinary shared credentials, 11 of 12
attacks read, create, delete or overwrite another tenant's data. With tenant-scoped credentials, the
**same buggy code leaks nothing**: AWS refuses each request.

**Noisy neighbour** (simulation, 60 s, backend capacity 100 req/s, one runaway client at 400 req/s,
two small tenants at 4 req/s):

| small tenant's requests served | |
|---|---|
| without per-tenant limits | 24.5% |
| with per-tenant token buckets | **99.4%** |

Also checked: requests with no verified token (401), with no tenant claim (403), and role escalation
(viewer writes, member deletes, member export: all 403). Five Terraform tests assert the security
properties of the infrastructure: no data permissions on the function role, tag-scoped tenant role, a
required `tenant_id` session tag, an immutable tenant attribute, JWT on every route, encryption,
point-in-time recovery and public-access blocks.

## Run it

```bash
python -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest                                            # 20 tests, mocked AWS
tenantsaas eval --gate                            # attack and noisy-neighbour evaluation
cd infra && terraform init -backend=false && terraform test   # 5 tests, mocked providers, nothing created
```

Deploying to a real account is `terraform apply` in `infra/` (it creates a Cognito pool, an HTTP API, a
Lambda, a DynamoDB table, an S3 bucket and a KMS key). On real AWS, IAM enforces the policy, so set
`ENFORCE_LOCALLY=false` (the Terraform default). Costs at low traffic are mostly the KMS key (about
$1/month); everything else is pay-per-request.

## Repository map

| path | what it is |
|---|---|
| [policies/tenant-data.json.tftpl](policies/tenant-data.json.tftpl) | the tenant-access policy, shared by Terraform and the tests |
| [src/tenantsaas/credentials.py](src/tenantsaas/credentials.py) | token vending machine; local policy enforcement for tests |
| [src/tenantsaas/handlers.py](src/tenantsaas/handlers.py) | the API handler (and the evaluation-only bug flag) |
| [src/tenantsaas/throttle.py](src/tenantsaas/throttle.py) | per-tenant token buckets |
| [src/tenantsaas/evaluate.py](src/tenantsaas/evaluate.py) | the attack suite and noisy-neighbour simulation |
| [infra/](infra/) | Terraform: Cognito, API Gateway, Lambda, IAM, DynamoDB, S3, KMS, and its tests |
| [docs/DESIGN.md](docs/DESIGN.md) | decisions, alternatives and trade-offs |
| [docs/known-limitations.md](docs/known-limitations.md) | what this does not prove |

## License

MIT
