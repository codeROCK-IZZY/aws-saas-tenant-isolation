# Design

## Tenancy model: pool, with isolation in the credentials

| model | isolation | cost and operations |
|---|---|---|
| silo: an account or stack per tenant | strongest | expensive; slow onboarding; hundreds of stacks to upgrade |
| bridge: a table or bucket per tenant | strong | IAM and quota limits on resource counts; many resources to manage |
| **pool: shared resources, tenant in every key** (chosen) | only as strong as the enforcement | cheapest; instant onboarding; one deployment |

The pool model is what most SaaS products run. Its weakness is that isolation usually lives only in
application code. This project moves the last line of defence into IAM.

## Decision: per-request tenant credentials with session tags (ABAC)

Alternatives considered:

- **Application filters only.** Every query includes the tenant. One forgotten filter is a breach; the
  evaluation's "shared credentials + injected bugs" row shows exactly that.
- **One IAM role per tenant.** Precise, but IAM roles per account are limited and each new tenant needs
  an IAM change. It also makes onboarding a deployment.
- **Session tags on one role (chosen).** One role, whose policy refers to `${aws:PrincipalTag/tenant_id}`.
  The tag is set by the function from the verified token. The role's trust policy requires the tag and
  allows no other tag keys. Onboarding a tenant needs no IAM change.

Cost: one `sts:AssumeRole` call per request (tens of milliseconds). In production, cache the
credentials per tenant inside the function instance for their lifetime (15 minutes here).

## Decision: the function's role has no data permissions

If the function role could read the table, one bug that used the wrong client would bypass everything.
The Terraform test `function_role_has_no_data_access` fails the build if any S3 or DynamoDB action
appears on that role.

## Decision: per-tenant throttling in DynamoDB

API Gateway stage throttling cannot tell tenants apart; usage plans need API keys, which this API
does not use. The bucket lives in the tenant's partition (so tenant credentials can update it), and
updates use a condition on the previous timestamp so concurrent Lambda instances cannot both spend the
same token. Under heavy contention it fails closed.

## How the offline tests enforce IAM

moto does not evaluate IAM conditions. The `Guarded*` clients evaluate the rendered policy before each
call with a deliberately small evaluator: Allow statements, action and resource wildcards,
`StringEquals`, `StringLike`, `ForAllValues:StringEquals` and principal-tag variables. Anything it does
not understand is a deny. The guarded clients extract the same request context IAM would use
(partition keys for `dynamodb:LeadingKeys`, object ARNs, the list prefix). This is a test oracle; real
IAM is the enforcement in production, and the Terraform tests check that the deployed policy is the
file the oracle reads.

## Evaluation design

- Each attack runs on a fresh mocked account, so one attack's damage cannot mask or cause another's.
- An attack "succeeds" if the attacker sees another tenant's data (names, file contents, keys), creates
  or deletes in another tenant, or obtains an upload URL into another tenant's prefix.
- The bug flag reproduces the common IDOR patterns: trusting `X-Tenant-Id`, `?tenant=`, `tenant_id` in
  the body, client-supplied `tenant/id` references, and a `Scan`-based export.
- The gate fails if the injected bugs stop leaking with shared credentials, because then the attacks
  would no longer be testing anything.
