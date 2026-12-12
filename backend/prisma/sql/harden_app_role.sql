-- ============================================================================
-- TrustVault: Controlled File Sharing Least-Privilege PostgreSQL Role Hardening Script
-- Run as a PostgreSQL admin/superuser AFTER running `prisma migrate deploy`.
-- Replace 'CHANGE_ME_APP_ROLE_PASSWORD' before running.
-- ============================================================================

DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'trustvault_app') THEN
    CREATE ROLE trustvault_app WITH LOGIN PASSWORD 'CHANGE_ME_APP_ROLE_PASSWORD' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
  END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO trustvault_app;

-- Normal CRUD for operational tables
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "User", "Session", "Document", "Share" TO trustvault_app;

-- Strictly append-only privileges on AuditLog (no UPDATE, DELETE, or TRUNCATE)
GRANT SELECT, INSERT ON TABLE "AuditLog" TO trustvault_app;
GRANT USAGE, SELECT ON SEQUENCE "AuditLog_sequence_seq" TO trustvault_app;

REVOKE UPDATE, DELETE, TRUNCATE ON TABLE "AuditLog" FROM trustvault_app;
