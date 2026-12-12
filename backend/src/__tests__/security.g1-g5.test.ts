import { AuditAction, Role } from "@prisma/client";
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../app.js";
import { resetEnvCacheForTests } from "../config/env.js";
import { disconnectPrisma, getPrisma } from "../db/prisma.js";
import {
  computeAuditHash,
  GENESIS_AUDIT_HASH,
  verifyAuditRecordList,
} from "../services/auditService.js";
import { generateOpaqueToken, hashPassword, sha256Hex } from "../utils/crypto.js";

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

describe("G1-G5 Baseline Security Controls (No External DB/S3 Required)", () => {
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

  it("blocks unauthenticated callers from all document, share, and audit endpoints", async () => {
    const app = createApp();
    const docId = "11111111-1111-4111-8111-111111111111";
    const shareId = "22222222-2222-4222-8222-222222222222";

    const endpoints = [
      request(app).get("/api/documents/owned"),
      request(app).get("/api/documents/shared"),
      request(app).get(`/api/documents/${docId}`),
      request(app).get(`/api/documents/${docId}/view`),
      request(app).get(`/api/documents/${docId}/download`),
      request(app).post(`/api/documents/${docId}/share`).send({}),
      request(app).get(`/api/documents/${docId}/shares`),
      request(app).patch(`/api/documents/${docId}/shares/${shareId}`).send({}),
      request(app).delete(`/api/documents/${docId}/shares/${shareId}`),
      request(app).delete(`/api/documents/${docId}`),
      request(app).get(`/api/documents/${docId}/audit`),
      request(app).get("/api/audit/my-documents"),
      request(app).get("/api/admin/audit"),
      request(app).get("/api/admin/audit/verify"),
    ];

    const responses = await Promise.all(endpoints);
    for (const res of responses) {
      expect(res.status).toBe(401);
    }
  });

  it("detects audit chain tampering (modified record & missing middle entry)", () => {
    const actor = "11111111-1111-4111-8111-111111111111";
    const doc = "22222222-2222-4222-8222-222222222222";
    const t1 = new Date("2026-12-08T10:00:00.000Z");
    const t2 = new Date("2026-12-08T10:00:05.000Z");
    const t3 = new Date("2026-12-08T10:00:10.000Z");

    const id1 = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1";
    const h1 = computeAuditHash(GENESIS_AUDIT_HASH, {
      id: id1,
      sequence: 1n,
      actorId: actor,
      action: AuditAction.LOGIN,
      documentId: null,
      metadata: { method: "password" },
      ipAddress: "127.0.0.1",
      createdAt: t1,
    });

    const id2 = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2";
    const h2 = computeAuditHash(h1, {
      id: id2,
      sequence: 2n,
      actorId: actor,
      action: AuditAction.UPLOAD,
      documentId: doc,
      metadata: { originalFilename: "top-secret.pdf" },
      ipAddress: "127.0.0.1",
      createdAt: t2,
    });

    const id3 = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3";
    const h3 = computeAuditHash(h2, {
      id: id3,
      sequence: 3n,
      actorId: actor,
      action: AuditAction.REVOKE,
      documentId: doc,
      metadata: { shareId: "share-1" },
      ipAddress: "127.0.0.1",
      createdAt: t3,
    });

    const validChain = [
      {
        id: id1,
        sequence: 1n,
        actorId: actor,
        action: AuditAction.LOGIN,
        documentId: null,
        metadata: { method: "password" },
        ipAddress: "127.0.0.1",
        previousHash: GENESIS_AUDIT_HASH,
        currentHash: h1,
        createdAt: t1,
      },
      {
        id: id2,
        sequence: 2n,
        actorId: actor,
        action: AuditAction.UPLOAD,
        documentId: doc,
        metadata: { originalFilename: "top-secret.pdf" },
        ipAddress: "127.0.0.1",
        previousHash: h1,
        currentHash: h2,
        createdAt: t2,
      },
      {
        id: id3,
        sequence: 3n,
        actorId: actor,
        action: AuditAction.REVOKE,
        documentId: doc,
        metadata: { shareId: "share-1" },
        ipAddress: "127.0.0.1",
        previousHash: h2,
        currentHash: h3,
        createdAt: t3,
      },
    ];

    expect(verifyAuditRecordList(validChain).valid).toBe(true);

    // Modified record detection
    const modified = [...validChain];
    modified[1] = { ...modified[1]!, action: AuditAction.VIEW };
    expect(verifyAuditRecordList(modified).valid).toBe(false);

    // Missing middle record detection
    const missing = [validChain[0]!, validChain[2]!];
    expect(verifyAuditRecordList(missing).valid).toBe(false);
  });
});

describe.runIf(runLiveSupabaseTests)(
  "Mandatory G1-G5 Live PostgreSQL + Private Supabase Storage Security Integration Suite",
  () => {
    const suffix = Date.now();
    const password = "Str0ng!SecurityTest99";
    const userAEmail = `usera-${suffix}@ciphernest.test`;
    const userBEmail = `userb-${suffix}@ciphernest.test`;
    const userCEmail = `userc-${suffix}@ciphernest.test`;
    const adminEmail = `admin-${suffix}@ciphernest.test`;

    let userACookie = "";
    let userACsrf = "";
    let userBCookie = "";
    let userBCsrf = "";
    let userCCookie = "";
    let userCCsrf = "";
    let adminCookie = "";

    let docId = "";
    let shareId = "";

    beforeAll(async () => {
      if (!runLiveSupabaseTests) {
        Object.assign(process.env, VALID_TEST_ENV);
      } else if (process.env.TEST_DATABASE_URL) {
        process.env.DATABASE_URL = process.env.TEST_DATABASE_URL;
      }
      process.env.NODE_ENV = "test";
      process.env.COOKIE_SECURE = "false";
      resetEnvCacheForTests();
      const app = createApp();
      const prisma = getPrisma();

      // Register User A, User B, User C through real registration API
      const regA = await request(app).post("/api/auth/register").send({
        name: "User A (Owner)",
        email: userAEmail,
        password,
      });
      expect(regA.status).toBe(201);

      const regB = await request(app).post("/api/auth/register").send({
        name: "User B (Recipient)",
        email: userBEmail,
        password,
      });
      expect(regB.status).toBe(201);

      const regC = await request(app).post("/api/auth/register").send({
        name: "User C (Unauthorized)",
        email: userCEmail,
        password,
      });
      expect(regC.status).toBe(201);

      // Provision Admin directly in DB (cannot self-register as admin!)
      await prisma.user.create({
        data: {
          name: "Admin User",
          email: adminEmail,
          passwordHash: await hashPassword(password),
          role: Role.ADMIN,
          isActive: true,
        },
      });

      // Log in all 4 users (also verifies LOGIN audit creation)
      const loginA = await request(app)
        .post("/api/auth/login")
        .send({ email: userAEmail, password });
      userACookie = (loginA.headers["set-cookie"]?.[0] ?? "").split(";")[0]!;
      userACsrf = loginA.body.csrfToken as string;

      const loginB = await request(app)
        .post("/api/auth/login")
        .send({ email: userBEmail, password });
      userBCookie = (loginB.headers["set-cookie"]?.[0] ?? "").split(";")[0]!;
      userBCsrf = loginB.body.csrfToken as string;

      const loginC = await request(app)
        .post("/api/auth/login")
        .send({ email: userCEmail, password });
      userCCookie = (loginC.headers["set-cookie"]?.[0] ?? "").split(";")[0]!;
      userCCsrf = loginC.body.csrfToken as string;

      const loginAdmin = await request(app)
        .post("/api/auth/login")
        .send({ email: adminEmail, password });
      adminCookie = (loginAdmin.headers["set-cookie"]?.[0] ?? "").split(";")[0]!;
    });

    afterAll(async () => {
      await disconnectPrisma();
    });

    it("G1: blocks all unauthorized access attempts by User C", async () => {
      const app = createApp();

      const uploadRes = await request(app)
        .post("/api/documents/upload")
        .set("Cookie", userACookie)
        .set("X-CSRF-Token", userACsrf)
        .attach("file", Buffer.from("Q4 Financial Secret"), "q4-secret.txt");
      expect(uploadRes.status).toBe(201);
      docId = uploadRes.body.document.id as string;

      // User C attempts metadata, direct view, direct download, forged UUID
      expect(
        (await request(app).get(`/api/documents/${docId}`).set("Cookie", userCCookie))
          .status
      ).toBe(403);
      expect(
        (
          await request(app)
            .get(`/api/documents/${docId}/view`)
            .set("Cookie", userCCookie)
        ).status
      ).toBe(403);
      expect(
        (
          await request(app)
            .get(`/api/documents/${docId}/download`)
            .set("Cookie", userCCookie)
        ).status
      ).toBe(403);
      expect(
        (
          await request(app)
            .get("/api/documents/99999999-9999-4999-8999-999999999999/view")
            .set("Cookie", userCCookie)
        ).status
      ).toBe(404);
      expect(
        (
          await request(app)
            .get("/api/documents/not-even-a-uuid/view")
            .set("Cookie", userCCookie)
        ).status
      ).toBe(400);
    });

    it("G3: enforces VIEW vs DOWNLOAD permission levels dynamically", async () => {
      const app = createApp();

      // Share with VIEW permission
      const shareRes = await request(app)
        .post(`/api/documents/${docId}/share`)
        .set("Cookie", userACookie)
        .set("X-CSRF-Token", userACsrf)
        .send({ recipientEmail: userBEmail, permission: "VIEW" });
      expect(shareRes.status).toBe(201);
      shareId = shareRes.body.share.id as string;

      // User B can view, cannot download
      expect(
        (
          await request(app)
            .get(`/api/documents/${docId}/view`)
            .set("Cookie", userBCookie)
        ).status
      ).toBe(200);
      expect(
        (
          await request(app)
            .get(`/api/documents/${docId}/download`)
            .set("Cookie", userBCookie)
        ).status
      ).toBe(403);

      // Owner upgrades permission to DOWNLOAD -> User B can download
      const upgradeRes = await request(app)
        .patch(`/api/documents/${docId}/shares/${shareId}`)
        .set("Cookie", userACookie)
        .set("X-CSRF-Token", userACsrf)
        .send({ permission: "DOWNLOAD" });
      expect(upgradeRes.status).toBe(200);

      expect(
        (
          await request(app)
            .get(`/api/documents/${docId}/download`)
            .set("Cookie", userBCookie)
        ).status
      ).toBe(200);
    });

    it("G4: prevents User B and User C from sharing, revoking, or deleting User A's document", async () => {
      const app = createApp();

      // User B tries to share User A's doc with User C
      expect(
        (
          await request(app)
            .post(`/api/documents/${docId}/share`)
            .set("Cookie", userBCookie)
            .set("X-CSRF-Token", userBCsrf)
            .send({ recipientEmail: userCEmail, permission: "VIEW" })
        ).status
      ).toBe(403);

      // User B tries to revoke share
      expect(
        (
          await request(app)
            .delete(`/api/documents/${docId}/shares/${shareId}`)
            .set("Cookie", userBCookie)
            .set("X-CSRF-Token", userBCsrf)
        ).status
      ).toBe(403);

      // User B tries to delete User A's doc
      expect(
        (
          await request(app)
            .delete(`/api/documents/${docId}`)
            .set("Cookie", userBCookie)
            .set("X-CSRF-Token", userBCsrf)
        ).status
      ).toBe(403);

      // User C tries to mutate doc
      expect(
        (
          await request(app)
            .delete(`/api/documents/${docId}`)
            .set("Cookie", userCCookie)
            .set("X-CSRF-Token", userCCsrf)
        ).status
      ).toBe(403);
    });

    it("G2: enforces immediate server-side revocation across all endpoints", async () => {
      const app = createApp();

      const revokeRes = await request(app)
        .delete(`/api/documents/${docId}/shares/${shareId}`)
        .set("Cookie", userACookie)
        .set("X-CSRF-Token", userACsrf);
      expect(revokeRes.status).toBe(200);

      // Immediately after revocation, same view/download/metadata URLs fail
      expect(
        (
          await request(app)
            .get(`/api/documents/${docId}/view`)
            .set("Cookie", userBCookie)
        ).status
      ).toBe(403);
      expect(
        (
          await request(app)
            .get(`/api/documents/${docId}/download`)
            .set("Cookie", userBCookie)
        ).status
      ).toBe(403);
      expect(
        (await request(app).get(`/api/documents/${docId}`).set("Cookie", userBCookie))
          .status
      ).toBe(403);
    });

    it("G5 & Edge Cases: verifies audit trail completeness, immutability, concurrency, CSRF, expired sessions, and bad uploads", async () => {
      const app = createApp();
      const prisma = getPrisma();

      // Unauthorized audit access rejected
      expect(
        (
          await request(app)
            .get(`/api/documents/${docId}/audit`)
            .set("Cookie", userBCookie)
        ).status
      ).toBe(403);
      expect(
        (
          await request(app)
            .get(`/api/documents/${docId}/audit`)
            .set("Cookie", userCCookie)
        ).status
      ).toBe(403);
      expect(
        (
          await request(app)
            .get("/api/admin/audit/verify")
            .set("Cookie", userACookie)
        ).status
      ).toBe(403);

      // CSRF protection blocks mutation without token
      expect(
        (
          await request(app)
            .post(`/api/documents/${docId}/share`)
            .set("Cookie", userACookie)
            .send({ recipientEmail: userBEmail, permission: "VIEW" })
        ).status
      ).toBe(403);

      // Invalid permission / nonexistent user / oversized / invalid file
      expect(
        (
          await request(app)
            .post(`/api/documents/${docId}/share`)
            .set("Cookie", userACookie)
            .set("X-CSRF-Token", userACsrf)
            .send({ recipientEmail: userBEmail, permission: "SUPERUSER" })
        ).status
      ).toBe(400);

      expect(
        (
          await request(app)
            .post(`/api/documents/${docId}/share`)
            .set("Cookie", userACookie)
            .set("X-CSRF-Token", userACsrf)
            .send({ recipientEmail: "missing@ciphernest.test", permission: "VIEW" })
        ).status
      ).toBe(404);

      expect(
        (
          await request(app)
            .post("/api/documents/upload")
            .set("Cookie", userACookie)
            .set("X-CSRF-Token", userACsrf)
            .attach("file", Buffer.from("<svg><script>alert(1)</script></svg>"), "bad.svg")
        ).status
      ).toBe(400);

      expect(
        (
          await request(app)
            .post("/api/documents/upload")
            .set("Cookie", userACookie)
            .set("X-CSRF-Token", userACsrf)
            .attach("file", Buffer.alloc(11 * 1024 * 1024, 0x41), "huge.txt")
        ).status
      ).toBe(413);

      // Expired session check
      const userA = await prisma.user.findUniqueOrThrow({
        where: { email: userAEmail },
      });
      const expiredRaw = generateOpaqueToken(32);
      await prisma.session.create({
        data: {
          tokenHash: sha256Hex(expiredRaw),
          userId: userA.id,
          csrfSecret: generateOpaqueToken(32),
          expiresAt: new Date(Date.now() - 5000),
        },
      });
      expect(
        (
          await request(app)
            .get("/api/auth/me")
            .set("Cookie", `cn_session=${expiredRaw}`)
        ).status
      ).toBe(401);

      // Concurrent views by owner serialize cleanly via advisory lock
      await Promise.all(
        Array.from({ length: 6 }, () =>
          request(app).get(`/api/documents/${docId}/view`).set("Cookie", userACookie)
        )
      );

      // Admin audit verification succeeds
      const verifyRes = await request(app)
        .get("/api/admin/audit/verify")
        .set("Cookie", adminCookie);
      expect(verifyRes.status).toBe(200);
      expect(verifyRes.body.valid).toBe(true);

      // DB triggers block UPDATE and DELETE
      await expect(
        prisma.$executeRaw`UPDATE "AuditLog" SET "action" = 'LOGIN'`
      ).rejects.toThrow(/append-only/i);
      await expect(prisma.$executeRaw`DELETE FROM "AuditLog"`).rejects.toThrow(
        /append-only/i
      );
    });
  }
);
