import fs from "node:fs";
import path from "node:path";
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { parseEnv, resetEnvCacheForTests } from "../config/env.js";
import { createApp } from "../app.js";

const VALID_TEST_ENV: NodeJS.ProcessEnv = {
  NODE_ENV: "test",
  PORT: "4000",
  FRONTEND_ORIGIN: "http://localhost:5173",
  TRUST_PROXY: "false",
  DATABASE_URL: "postgresql://ciphernest:test@localhost:5432/ciphernest?schema=public",
  SESSION_SECRET: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
  SESSION_TTL_HOURS: "12",
  COOKIE_SECURE: "false",
  LOGIN_RATE_LIMIT_WINDOW_MS: "900000",
  LOGIN_RATE_LIMIT_MAX_ATTEMPTS: "10",
  SUPABASE_URL: "https://example.supabase.co",
  SUPABASE_SECRET_KEY: "test-supabase-secret-key",
  SUPABASE_BUCKET: "ciphernest-private",
  MAX_UPLOAD_SIZE_BYTES: "10485760",
};

describe("Phase 1: Configuration, Security Headers & Schema Foundations", () => {
  const originalEnv = { ...process.env };

  beforeAll(() => {
    Object.assign(process.env, VALID_TEST_ENV);
    resetEnvCacheForTests();
  });

  afterAll(() => {
    process.env = originalEnv;
    resetEnvCacheForTests();
  });

  it("rejects insecure configuration when SESSION_SECRET is too short", () => {
    expect(() =>
      parseEnv({
        ...VALID_TEST_ENV,
        SESSION_SECRET: "short",
      })
    ).toThrow(/SESSION_SECRET/);
  });

  it("rejects production startup if COOKIE_SECURE is false", () => {
    expect(() =>
      parseEnv({
        ...VALID_TEST_ENV,
        NODE_ENV: "production",
        COOKIE_SECURE: "false",
      })
    ).toThrow(/COOKIE_SECURE/);
  });

  it("returns 404 JSON without leaking X-Powered-By header on unknown routes", async () => {
    const app = createApp();
    const res = await request(app).get("/api/nonexistent-route");

    expect(res.status).toBe(404);
    expect(res.body).toEqual({ error: "Not found" });
    expect(res.headers["x-powered-by"]).toBeUndefined();
    expect(res.headers["x-content-type-options"]).toBe("nosniff");
    expect(res.headers["referrer-policy"]).toBe("no-referrer");
  });

  it("includes append-only audit log triggers and partial unique share index in migration SQL", () => {
    const migrationPath = path.resolve(
      process.cwd(),
      "prisma/migrations/20261208000000_init/migration.sql"
    );
    const sql = fs.readFileSync(migrationPath, "utf-8");

    expect(sql).toContain('CREATE TRIGGER trg_audit_log_immutable');
    expect(sql).toContain('BEFORE UPDATE OR DELETE ON "AuditLog"');
    expect(sql).toContain('CREATE UNIQUE INDEX "Share_active_document_recipient_key"');
    expect(sql).toContain('CONSTRAINT "Share_no_self_share" CHECK ("ownerId" <> "recipientId")');
    expect(sql).toContain('CREATE TRIGGER trg_share_owner_consistency');
  });
});
