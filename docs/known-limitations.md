# Known limitations

- **Not run against a real AWS account in CI.** IAM enforcement is reproduced offline by evaluating the
  rendered policy. The evaluator is small and conservative, but it is not IAM. Running the attack suite
  against a deployed stack (`ENFORCE_LOCALLY=false`) is the real proof; it costs money and needs an
  account, so it is not part of CI.
- **Credentials are not cached.** Every request calls `sts:AssumeRole`. At high volume, cache per
  tenant per function instance, and watch STS request limits.
- **Within-tenant authorisation is application code.** Roles (viewer, member, admin) are checked in the
  handler. ABAC protects tenants from each other, not users inside a tenant from each other.
- **Presigned URLs.** A URL carries the signer's permissions until it expires (5 minutes here). It cannot
  write outside the tenant prefix, but anyone holding it can use it during that window.
- **Noisy-neighbour numbers come from a simulation** with a simple proportional-sharing model, not a load
  test. They show the mechanism, not production capacity.
- **Onboarding is not included.** Creating a tenant (Cognito users with the immutable `tenant_id`, plan
  and role) would be an admin-only flow; here tenants are seeded by the evaluation.
- **KMS.** Tenant data shares one KMS key. Per-tenant keys (for crypto-shredding on offboarding) are a
  common next step for regulated customers.
