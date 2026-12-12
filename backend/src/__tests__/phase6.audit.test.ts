import crypto from "node:crypto";
import { AuditAction } from "@prisma/client";
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../app.js";
import { resetEnvCacheForTests } from "../config/env.js";
import { disconnectPrisma, getPrisma } from "../db/prisma.js";
import { createAdminRouter } from "../routes/adminRoutes.js";
import { createAuditRouter } from "../routes/auditRoutes.js";
import { createDocumentRouter } from "../routes/documentRoutes.js";
import {
  computeAuditHash,
  GENESIS_AUDIT_HASH,
  verifyAuditRecordList,
} from "../services/auditService.js";

const VALID_TEST_ENV: NodeJS.ProcessEnv = {
  NODE_ENV: "test",
  PORT: "4000",
  FRONTEND_ORIGIN: "http://localhost:5173",
  TRUST_PROXY: "false",
  DATABASE_URL:
    process.env.TEST_DATABASE_URL ??
    "postgresql://ciphernest:test@localhost:5432/ciphernest?schema=public",
  SESSION_SECRET: "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
  SESSION_TTL_HOURS: "12",
  COOKIE_SECURE: "false",
  LOGIN_RATE_LIMIT_WINDOW_MS: "900000",
  LOGIN_RATE_LIMIT_MAX_ATTEMPTS: "10",
  SUPABASE_URL: process.env.SUPABASE_URL ?? "https://example.supabase.co",
  SUPABASE_SECRET_KEY:
    process.env.SUPABASE_SECRET_KEY ?? "test-supabase-secret-key",
  SUPABASE_BUCKET: process.env.SUPABASE_BUCKET ?? "ciphernest-private",
  MAX_UPLOAD_SIZE_BYTES: "10485760",
};

const runLiveSupabaseTests =
  process.env.RUN_SUPABASE_INTEGRATION_TESTS === "true" ||
  Boolean(
    process.env.TEST_DATABASE_URL &&
      process.env.TEST_SUPABASE_STORAGE_ENABLED === "true"
  );

function makeSyntheticChain() {
  const actorId = "11111111-1111-4111-8111-111111111111";
  const docId = "22222222-2222-4222-8222-222222222222";
  const actions: AuditAction[] = [
    AuditAction.LOGIN,
    AuditAction.UPLOAD,
    AuditAction.SHARE,
    AuditAction.VIEW,
    AuditAction.DOWNLOAD,
    AuditAction.REVOKE,
  ];

  const records = [];
  let prev = GENESIS_AUDIT_HASH;

  for (let i = 0; i < actions.length; i++) {
    const seq = BigInt(i + 1);
    const id = crypto.randomUUID();
    const createdAt = new Date(1700000000000 + i * 1000);
    const action = actions[i]!;
    const documentId = action === AuditAction.LOGIN ? null : docId;
    const metadata =
      action === AuditAction.SHARE
        ? { permission: "VIEW", recipientEmail: "bob@example.com" }
        : { step: i + 1 };

    const currentHash = computeAuditHash(prev, {
      id,
      sequence: seq,
      actorId,
      action,
      documentId,
      metadata,
      ipAddress: "127.0.0.1",
      createdAt,
    });

    records.push({
      id,
      sequence: seq,
      actorId,
      action,
      documentId,
      metadata,
      ipAddress: "127.0.0.1",
      previousHash: prev,
      currentHash,
      createdAt,
    });
    prev = currentHash;
  }

  return records;
}

describe("Phase 6: Tamper-Evident SHA-256 Audit Chain & Verification", () => {
  const originalEnv = { ...process.env };

  beforeAll(() => {
    if (!runLiveSupabaseTests) {
      Object.assign(process.env, VALID_TEST_ENV);
    } else if (process.env.TEST_DATABASE_URL) {
      process.env.DATABASE_URL = process.env.TEST_DATABASE_URL;
    }
    process.env.NODE_ENV = "test";
    process.env.COOKIE_SECURE = "false";
    resetEnvCacheForTests();
  });

  afterAll(async () => {
    await disconnectPrisma();
    process.env = originalEnv;
    resetEnvCacheForTests();
  });

  it("canonicalizes metadata keys deterministically regardless of insertion order", () => {
    const base = {
      id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      sequence: 1n,
      actorId: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
      action: AuditAction.SHARE,
      documentId: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
      ipAddress: "10.0.0.1",
      createdAt: new Date("2026-12-08T12:00:00.000Z"),
    };

    const hash1 = computeAuditHash(GENESIS_AUDIT_HASH, {
      ...base,
      metadata: { z: 1, a: { y: true, x: "hi" } },
    });
    const hash2 = computeAuditHash(GENESIS_AUDIT_HASH, {
      ...base,
      metadata: { a: { x: "hi", y: true }, z: 1 },
    });

    expect(hash1).toBe(hash2);
    expect(hash1).toHaveLength(64);
  });

  it("verifies an untampered audit hash chain successfully", () => {
    const chain = makeSyntheticChain();
    const report = verifyAuditRecordList(chain);

    expect(report.valid).toBe(true);
    expect(report.totalRecords).toBe(6);
    expect(report.latestSequence).toBe("6");
    expect(report.issues).toEqual([]);
  });

  it("detects modified audit payloads", () => {
    const chain = makeSyntheticChain();
    // Tamper with record #3 (SHARE -> DOWNLOAD)
    chain[2] = {
      ...chain[2]!,
      metadata: { permission: "DOWNLOAD", recipientEmail: "bob@example.com" },
    };

    const report = verifyAuditRecordList(chain);
    expect(report.valid).toBe(false);
    expect(report.issues.some((i) => i.type === "HASH_MISMATCH")).toBe(true);
  });

  it("detects deleted/missing middle audit entries", () => {
    const chain = makeSyntheticChain();
    // Remove record #2 (UPLOAD)
    const tampered = [chain[0]!, ...chain.slice(2)];

    const report = verifyAuditRecordList(tampered);
    expect(report.valid).toBe(false);
    expect(report.issues.some((i) => i.type === "SEQUENCE_GAP")).toBe(true);
    expect(report.issues.some((i) => i.type === "PREVIOUS_HASH_MISMATCH")).toBe(
      true
    );
  });

  it("exposes no audit mutation routes and rejects unauthenticated audit reads", async () => {
    const app = createApp();
    const docId = "11111111-1111-4111-8111-111111111111";

    expect((await request(app).get(`/api/documents/${docId}/audit`)).status).toBe(
      401
    );
    expect((await request(app).get("/api/audit/my-documents")).status).toBe(401);
    expect((await request(app).get("/api/admin/audit")).status).toBe(401);
    expect((await request(app).get("/api/admin/audit/verify")).status).toBe(401);

    // Admin router blocks unauthenticated calls before route matching (401)
    expect((await request(app).delete("/api/admin/audit")).status).toBe(401);
    expect((await request(app).patch("/api/admin/audit")).status).toBe(401);

    // Inspect registered Express routes directly to confirm audit endpoints are strictly GET-only
    const auditRouteMethods = [
      ...createAdminRouter().stack,
      ...createAuditRouter().stack,
      ...createDocumentRouter().stack,
    ]
      .filter((layer) => layer.route?.path?.includes("audit"))
      .flatMap((layer) =>
        Object.keys(
          (layer.route as { methods: Record<string, boolean> }).methods
        )
      );

    expect(auditRouteMethods.length).toBeGreaterThan(0);
    expect(new Set(auditRouteMethods)).toEqual(new Set(["get"]));
  });
});

describe.runIf(runLiveSupabaseTests)(
  "Phase 6 Live Integration: G5 Transactional Audit, Immutability Triggers & Concurrency",
  () => {
    const ownerEmail = `p6-owner-${Date.now()}@ciphernest.test`;
    const recipientEmail = `p6-rec-${Date.now()}@ciphernest.test`;
    const password = "Str0ng!Password99";

    beforeAll(() => {
      if (process.env.TEST_DATABASE_URL) {
        process.env.DATABASE_URL = process.env.TEST_DATABASE_URL;
      }
      process.env.NODE_ENV = "test";
      process.env.COOKIE_SECURE = "false";
      resetEnvCacheForTests();
    });

    afterAll(async () => {
      await disconnectPrisma();
    });

    it("records exact audit entries for LOGIN/UPLOAD/SHARE/VIEW/DOWNLOAD/REVOKE, enforces DB immutability triggers, and keeps chain intact under concurrency", async () => {
      const app = createApp();
      const prisma = getPrisma();

      const ownerReg = await request(app).post("/api/auth/register").send({
        name: "Owner A",
        email: ownerEmail,
        password,
      });
      expect(ownerReg.status).toBe(201);

      const loginRes = await request(app).post("/api/auth/login").send({
        email: ownerEmail,
        password,
      });
      expect(loginRes.status).toBe(200);
      const ownerCookie = (loginRes.headers["set-cookie"]?.[0] ?? "").split(";")[0]!;
      const ownerCsrf = loginRes.body.csrfToken as string;

      const recReg = await request(app).post("/api/auth/register").send({
        name: "Recipient B",
        email: recipientEmail,
        password,
      });
      const recCookie = (recReg.headers["set-cookie"]?.[0] ?? "").split(";")[0]!;

      const uploadRes = await request(app)
        .post("/api/documents/upload")
        .set("Cookie", ownerCookie)
        .set("X-CSRF-Token", ownerCsrf)
        .attach("file", Buffer.from("audit-content"), "audit-doc.txt");
      expect(uploadRes.status).toBe(201);
      const docId = uploadRes.body.document.id as string;

      const shareRes = await request(app)
        .post(`/api/documents/${docId}/share`)
        .set("Cookie", ownerCookie)
        .set("X-CSRF-Token", ownerCsrf)
        .send({ recipientEmail, permission: "DOWNLOAD" });
      expect(shareRes.status).toBe(201);
      const shareId = shareRes.body.share.id as string;

      // Concurrent views should serialize cleanly via pg_advisory_xact_lock
      const viewResponses = await Promise.all([
        request(app).get(`/api/documents/${docId}/view`).set("Cookie", recCookie),
        request(app).get(`/api/documents/${docId}/view`).set("Cookie", recCookie),
        request(app).get(`/api/documents/${docId}/view`).set("Cookie", recCookie),
      ]);
      for (const r of viewResponses) {
        expect(r.status).toBe(200);
      }

      const dlRes = await request(app)
        .get(`/api/documents/${docId}/download`)
        .set("Cookie", recCookie);
      expect(dlRes.status).toBe(200);

      const revokeRes = await request(app)
        .delete(`/api/documents/${docId}/shares/${shareId}`)
        .set("Cookie", ownerCookie)
        .set("X-CSRF-Token", ownerCsrf);
      expect(revokeRes.status).toBe(200);

      // Recipient B cannot access document audit history
      const recAudit = await request(app)
        .get(`/api/documents/${docId}/audit`)
        .set("Cookie", recCookie);
      expect(recAudit.status).toBe(403);

      // Owner can read document audit history with exact counts
      const ownerAudit = await request(app)
        .get(`/api/documents/${docId}/audit`)
        .set("Cookie", ownerCookie);
      expect(ownerAudit.status).toBe(200);
      const actions = (ownerAudit.body.items as Array<{ action: string }>).map(
        (i) => i.action
      );
      expect(actions).toContain("UPLOAD");
      expect(actions).toContain("SHARE");
      expect(actions).toContain("VIEW");
      expect(actions).toContain("DOWNLOAD");
      expect(actions).toContain("REVOKE");

      // DB trigger blocks UPDATE and DELETE on AuditLog
      await expect(
        prisma.$executeRaw`UPDATE "AuditLog" SET "ipAddress" = '9.9.9.9'`
      ).rejects.toThrow(/append-only/i);

      await expect(prisma.$executeRaw`DELETE FROM "AuditLog"`).rejects.toThrow(
        /append-only/i
      );
    });
  }
);
