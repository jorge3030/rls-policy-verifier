# `rls-policy-verifier`

Zero-dependency Python 3 static auditor for PostgreSQL `.sql` migration files. Verifies that every persistent `CREATE TABLE` enforces **both** `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`, defines at least one `CREATE POLICY`, blocks permissive `USING (true)` bypasses, and guards `current_setting(...)` with fail-closed `NULLIF(current_setting('...', true), '')`.

## Why This Exists

Two subtle PostgreSQL RLS mistakes silently break multi-tenant SaaS isolation:
1. **Forgetting `FORCE ROW LEVEL SECURITY`:** Without `FORCE`, any connection running as the table owner (extremely common in ORM/migration setups) silently bypasses every RLS policy.
2. **Bare `current_setting('app.current_tenant_id')::uuid`:** When the session variable is unset or reset to `''` by a connection pooler (`PgBouncer`), PostgreSQL throws an unhandled UUID cast error instead of failing closed (`0` rows). Wrapping it in `NULLIF(current_setting('app.current_tenant_id', true), '')::uuid` prevents crashes and fails closed cleanly.

## Audit Rules

| Rule ID | Severity | Check |
|---|---|---|
| `RLS-001` | `ERROR` | Missing `ALTER TABLE <table> ENABLE ROW LEVEL SECURITY;` |
| `RLS-002` | `ERROR` | Missing `ALTER TABLE <table> FORCE ROW LEVEL SECURITY;` |
| `RLS-003` | `ERROR` | Table has `0` `CREATE POLICY` definitions |
| `RLS-004` | `ERROR` | Policy calls `current_setting(...)` without fail-closed `NULLIF(current_setting('...', true), '')` |
| `RLS-005` | `WARNING` | Non-SELECT policy defines `USING (...)` without `WITH CHECK (...)` |
| `RLS-006` | `ERROR` | Policy contains permissive `USING (true)` or `WITH CHECK (true)` bypass |

## Quick Start

Requires Python `3.9+` (standard library only):

```bash
# Run built-in verification suite
python3 -B rls_policy_verifier.py --self-test

# Audit an entire migrations directory (supports cross-file ALTER TABLE / CREATE POLICY)
python3 -B rls_policy_verifier.py ./migrations --allow-global-table schema_migrations

# Strict CI mode with JSON output
python3 -B rls_policy_verifier.py ./migrations --fail-on-warn --json
```

### Inline Global-Table Exemption
For intentionally non-tenant lookup tables, add an explicit SQL comment in the migration:
```sql
-- rls-verifier: ignore-table countries
CREATE TABLE countries (code CHAR(2) PRIMARY KEY, name TEXT NOT NULL);
```

## License

MIT License — see [LICENSE](./LICENSE). Maintained by **Sovereign Micro-Tools**.
