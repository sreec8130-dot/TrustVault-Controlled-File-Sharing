import { AuditAction, Role, SharePermission } from "@prisma/client";
import request from "supertest";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../app.js";
import { resetEnvCacheForTests } from "../config/env.js";
import { disconnectPrisma, getPrisma } from "../db/prisma.js";
import { evaluateDocumentPolicy } from "../services/authorizationService.js";
import { setClockForTests } from "../utils/clock.js";
import { hashPassword } from "../utils/crypto.js";
import {
  createShareSchema,
  updateSharePermissionSchema,
} from "../validation/shareSchemas.js";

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

const runLiveSupabaseTests =
  process.env.RUN_SUPABASE_INTEGRATION_TESTS === "true" ||
  Boolean(
    process.env.TEST_DATABASE_URL &&
      process.env.TEST_SUPABASE_STORAGE_ENABLED === "true"
  );

describe("Expiring Document Access: Validation & Policy Unit Tests", () => {
  const originalEnv = { ...process.env };
  const ownerId = "11111111-1111-4111-8111-111111111111";
  const recipientId = "22222222-2222-4222-8222-222222222222";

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

  afterEach(() => {
    setClockForTests(null);
  });

  afterAll(async () => {
    await disconnectPrisma();
    process.env = originalEnv;
    resetEnvCacheForTests();
  });

  it("validates ISO UTC/offset expiration timestamps and rejects malformed or timezone-less dates", () => {
    expect(
      createShareSchema.safeParse({
        recipientEmail: "bob@example.com",
        permission: "VIEW",
        expiresAt: "2026-12-25T15:30:00.000Z",
      }).success
    ).toBe(true);

    expect(
      createShareSchema.safeParse({
        recipientEmail: "bob@example.com",
        permission: "VIEW",
        expiresAt: null,
      }).success
    ).toBe(true);

    expect(
      updateSharePermissionSchema.safeParse({
        expiresAt: "2026-12-25T15:30:00+05:30",
      }).success
    ).toBe(true);

    for (const invalid of [
      "2026-12-25T15:30", // missing timezone offset
      "2026-02-30T10:00:00Z", // invalid calendar date
      "not-a-timestamp",
      "",
    ]) {
      expect(
        createShareSchema.safeParse({
          recipientEmail: "bob@example.com",
          permission: "VIEW",
          expiresAt: invalid,
        }).success
      ).toBe(false);
    }
  });

  it("evaluates share expiration accurately against fixed server UTC timestamps", () => {
    const beforeExp = new Date("2026-12-10T10:00:00.000Z");
    const exactExp = new Date("2026-12-10T12:00:00.000Z");
    const afterExp = new Date("2026-12-10T12:00:01.000Z");

    // 1. No expiration (null) stays allowed
    expect(
      evaluateDocumentPolicy({
        user: { id: recipientId, role: Role.USER, isActive: true },
        document: { ownerId, deletedAt: null },
        activeShare: {
          permission: SharePermission.DOWNLOAD,
          isActive: true,
          expiresAt: null,
          revokedAt: null,
        },
        operation: "DOWNLOAD_DOCUMENT",
        now: afterExp,
      }).allowed
    ).toBe(true);

    // 2. Before expiration -> allowed
    expect(
      evaluateDocumentPolicy({
        user: { id: recipientId, role: Role.USER, isActive: true },
        document: { ownerId, deletedAt: null },
        activeShare: {
          permission: SharePermission.VIEW,
          isActive: true,
          expiresAt: exactExp,
          revokedAt: null,
        },
        operation: "VIEW_DOCUMENT",
        now: beforeExp,
      }).allowed
    ).toBe(true);

    // 3. At or after expiration -> denied with expired: true
    const deniedAtExact = evaluateDocumentPolicy({
      user: { id: recipientId, role: Role.USER, isActive: true },
      document: { ownerId, deletedAt: null },
      activeShare: {
        permission: SharePermission.DOWNLOAD,
        isActive: true,
        expiresAt: exactExp,
        revokedAt: null,
      },
      operation: "VIEW_DOCUMENT",
      now: exactExp,
    });
    expect(deniedAtExact.allowed).toBe(false);
    expect(deniedAtExact.expired).toBe(true);

    const deniedAfter = evaluateDocumentPolicy({
      user: { id: recipientId, role: Role.USER, isActive: true },
      document: { ownerId, deletedAt: null },
      activeShare: {
        permission: SharePermission.DOWNLOAD,
        isActive: true,
        expiresAt: exactExp,
        revokedAt: null,
      },
      operation: "DOWNLOAD_DOCUMENT",
      now: afterExp,
    });
    expect(deniedAfter.allowed).toBe(false);
    expect(deniedAfter.expired).toBe(true);

    // 4. Revoked share with future expiration remains denied
    const revokedFuture = evaluateDocumentPolicy({
      user: { id: recipientId, role: Role.USER, isActive: true },
      document: { ownerId, deletedAt: null },
      activeShare: {
        permission: SharePermission.DOWNLOAD,
        isActive: false,
        expiresAt: afterExp,
        revokedAt: beforeExp,
      },
      operation: "VIEW_DOCUMENT",
      now: beforeExp,
    });
    expect(revokedFuture.allowed).toBe(false);

    // 5. Owner retains access even after share expires
    expect(
      evaluateDocumentPolicy({
        user: { id: ownerId, role: Role.USER, isActive: true },
        document: { ownerId, deletedAt: null },
        activeShare: null,
        operation: "DOWNLOAD_DOCUMENT",
        now: afterExp,
      }).allowed
    ).toBe(true);
  });
});

describe.runIf(runLiveSupabaseTests)(
  "Expiring Document Access: Live PostgreSQL + Supabase Storage Integration Tests",
  () => {
    const suffix = Date.now();
    const password = "Str0ng!ExpireTest99";
    const ownerEmail = `exp-owner-${suffix}@ciphernest.test`;
    const recipientEmail = `exp-rec-${suffix}@ciphernest.test`;
    const otherEmail = `exp-other-${suffix}@ciphernest.test`;
    const adminEmail = `exp-admin-${suffix}@ciphernest.test`;

    let ownerCookie = "";
    let ownerCsrf = "";
    let recipientCookie = "";
    let recipientCsrf = "";
    let otherCookie = "";
    let otherCsrf = "";
    let adminCookie = "";

    const T0 = new Date("2026-12-10T10:00:00.000Z");
    const T_EXP = new Date("2026-12-10T12:00:00.000Z");
    const T_BEFORE = new Date("2026-12-10T11:30:00.000Z");
    const T_AFTER = new Date("2026-12-10T12:05:00.000Z");
    const T_FUTURE = new Date("2026-12-10T18:00:00.000Z");

    let permanentDocId = "";
    let expiringDocId = "";
    let expiringShareId = "";

    beforeAll(async () => {
      if (process.env.TEST_DATABASE_URL) {
        process.env.DATABASE_URL = process.env.TEST_DATABASE_URL;
      }
      process.env.NODE_ENV = "test";
      process.env.COOKIE_SECURE = "false";
      resetEnvCacheForTests();
      setClockForTests(() => T0);

      const app = createApp();
      const prisma = getPrisma();

      const regOwner = await request(app).post("/api/auth/register").send({
        name: "Exp Owner",
        email: ownerEmail,
        password,
      });
      expect(regOwner.status).toBe(201);
      ownerCookie = (regOwner.headers["set-cookie"]?.[0] ?? "").split(";")[0]!;
      ownerCsrf = regOwner.body.csrfToken as string;

      const regRec = await request(app).post("/api/auth/register").send({
        name: "Exp Recipient",
        email: recipientEmail,
        password,
      });
      expect(regRec.status).toBe(201);
      recipientCookie = (regRec.headers["set-cookie"]?.[0] ?? "").split(";")[0]!;
      recipientCsrf = regRec.body.csrfToken as string;

      const regOther = await request(app).post("/api/auth/register").send({
        name: "Exp Stranger",
        email: otherEmail,
        password,
      });
      expect(regOther.status).toBe(201);
      otherCookie = (regOther.headers["set-cookie"]?.[0] ?? "").split(";")[0]!;
      otherCsrf = regOther.body.csrfToken as string;

      await prisma.user.create({
        data: {
          name: "Exp Admin",
          email: adminEmail,
          passwordHash: await hashPassword(password),
          role: Role.ADMIN,
          isActive: true,
        },
      });
      const loginAdmin = await request(app)
        .post("/api/auth/login")
        .send({ email: adminEmail, password });
      adminCookie = (loginAdmin.headers["set-cookie"]?.[0] ?? "").split(";")[0]!;

      // Upload 2 documents owned by Owner
      const up1 = await request(app)
        .post("/api/documents/upload")
        .set("Cookie", ownerCookie)
        .set("X-CSRF-Token", ownerCsrf)
        .attach("file", Buffer.from("never-expires-doc"), "permanent.txt");
      expect(up1.status).toBe(201);
      permanentDocId = up1.body.document.id as string;

      const up2 = await request(app)
        .post("/api/documents/upload")
        .set("Cookie", ownerCookie)
        .set("X-CSRF-Token", ownerCsrf)
        .attach("file", Buffer.from("expiring-secret-doc"), "expiring.txt");
      expect(up2.status).toBe(201);
      expiringDocId = up2.body.document.id as string;
    }, 45_000);

    afterEach(() => {
      setClockForTests(() => T0);
    });

    afterAll(async () => {
      setClockForTests(null);
      await disconnectPrisma();
    });

    it("1 & 2: share without expiration and share before expiration work as expected", async () => {
      const app = createApp();
      setClockForTests(() => T0);

      // Reject past expiration on share creation
      const pastShare = await request(app)
        .post(`/api/documents/${expiringDocId}/share`)
        .set("Cookie", ownerCookie)
        .set("X-CSRF-Token", ownerCsrf)
        .send({
          recipientEmail,
          permission: "DOWNLOAD",
          expiresAt: "2026-12-10T09:00:00.000Z",
        });
      expect(pastShare.status).toBe(400);

      // Share permanentDocId with no expiration
      const permShare = await request(app)
        .post(`/api/documents/${permanentDocId}/share`)
        .set("Cookie", ownerCookie)
        .set("X-CSRF-Token", ownerCsrf)
        .send({
          recipientEmail,
          permission: "VIEW",
          expiresAt: null,
        });
      expect(permShare.status).toBe(201);
      expect(permShare.body.share.expiresAt).toBeNull();
      expect(permShare.body.share.status).toBe("ACTIVE");

      // Share expiringDocId with T_EXP
      const expShare = await request(app)
        .post(`/api/documents/${expiringDocId}/share`)
        .set("Cookie", ownerCookie)
        .set("X-CSRF-Token", ownerCsrf)
        .send({
          recipientEmail,
          permission: "DOWNLOAD",
          expiresAt: T_EXP.toISOString(),
        });
      expect(expShare.status).toBe(201);
      expect(expShare.body.share.expiresAt).toBe(T_EXP.toISOString());
      expiringShareId = expShare.body.share.id as string;

      // Before expiration (T_BEFORE): recipient can view & download expiringDocId, and view permanentDocId
      setClockForTests(() => T_BEFORE);
      expect(
        (
          await request(app)
            .get(`/api/documents/${expiringDocId}/view`)
            .set("Cookie", recipientCookie)
        ).status
      ).toBe(200);
      expect(
        (
          await request(app)
            .get(`/api/documents/${expiringDocId}/download`)
            .set("Cookie", recipientCookie)
        ).status
      ).toBe(200);
      expect(
        (
          await request(app)
            .get(`/api/documents/${permanentDocId}/view`)
            .set("Cookie", recipientCookie)
        ).status
      ).toBe(200);
    });

    it("3, 4 & 7: denies recipient across all URLs/IDs after expiration while owner retains access and permanent share works", async () => {
      const app = createApp();
      setClockForTests(() => T_AFTER);

      // 3 & 4: Expired share denied on metadata, view, download
      const metaDenied = await request(app)
        .get(`/api/documents/${expiringDocId}`)
        .set("Cookie", recipientCookie);
      expect(metaDenied.status).toBe(403);
      expect(metaDenied.body.code).toBe("SHARE_EXPIRED");

      const viewDenied = await request(app)
        .get(`/api/documents/${expiringDocId}/view`)
        .set("Cookie", recipientCookie);
      expect(viewDenied.status).toBe(403);

      const dlDenied = await request(app)
        .get(`/api/documents/${expiringDocId}/download`)
        .set("Cookie", recipientCookie);
      expect(dlDenied.status).toBe(403);

      // Shared list shows EXPIRED status for expiringDocId and ACTIVE for permanentDocId
      const sharedList = await request(app)
        .get("/api/documents/shared")
        .set("Cookie", recipientCookie);
      expect(sharedList.status).toBe(200);
      const expItem = (
        sharedList.body.items as Array<{
          documentId: string;
          status: string;
          canView: boolean;
          canDownload: boolean;
        }>
      ).find((i) => i.documentId === expiringDocId);
      expect(expItem?.status).toBe("EXPIRED");
      expect(expItem?.canView).toBe(false);
      expect(expItem?.canDownload).toBe(false);

      // Permanent share still works after T_AFTER
      expect(
        (
          await request(app)
            .get(`/api/documents/${permanentDocId}/view`)
            .set("Cookie", recipientCookie)
        ).status
      ).toBe(200);

      // 7: Owner still has full access after expiration
      expect(
        (
          await request(app)
            .get(`/api/documents/${expiringDocId}/view`)
            .set("Cookie", ownerCookie)
        ).status
      ).toBe(200);
      expect(
        (
          await request(app)
            .get(`/api/documents/${expiringDocId}/download`)
            .set("Cookie", ownerCookie)
        ).status
      ).toBe(200);
    });

    it("6: non-owners cannot modify share expiration, while owner can extend and then revoke", async () => {
      const app = createApp();
      setClockForTests(() => T_AFTER);

      // Recipient B cannot extend their own expired share
      expect(
        (
          await request(app)
            .patch(`/api/documents/${expiringDocId}/shares/${expiringShareId}`)
            .set("Cookie", recipientCookie)
            .set("X-CSRF-Token", recipientCsrf)
            .send({ expiresAt: T_FUTURE.toISOString() })
        ).status
      ).toBe(403);

      // Unauthorized User C cannot change expiration
      expect(
        (
          await request(app)
            .patch(`/api/documents/${expiringDocId}/shares/${expiringShareId}`)
            .set("Cookie", otherCookie)
            .set("X-CSRF-Token", otherCsrf)
            .send({ expiresAt: T_FUTURE.toISOString() })
        ).status
      ).toBe(403);

      // Owner extends expiration to T_FUTURE -> recipient access is restored
      const extendRes = await request(app)
        .patch(`/api/documents/${expiringDocId}/shares/${expiringShareId}`)
        .set("Cookie", ownerCookie)
        .set("X-CSRF-Token", ownerCsrf)
        .send({ expiresAt: T_FUTURE.toISOString() });
      expect(extendRes.status).toBe(200);
      expect(extendRes.body.share.status).toBe("ACTIVE");

      expect(
        (
          await request(app)
            .get(`/api/documents/${expiringDocId}/view`)
            .set("Cookie", recipientCookie)
        ).status
      ).toBe(200);

      // 5: Owner revokes share even though T_FUTURE is in the future -> immediately denied
      const revokeRes = await request(app)
        .delete(`/api/documents/${expiringDocId}/shares/${expiringShareId}`)
        .set("Cookie", ownerCookie)
        .set("X-CSRF-Token", ownerCsrf);
      expect(revokeRes.status).toBe(200);

      expect(
        (
          await request(app)
            .get(`/api/documents/${expiringDocId}/view`)
            .set("Cookie", recipientCookie)
        ).status
      ).toBe(403);
      expect(
        (
          await request(app)
            .get(`/api/documents/${expiringDocId}/download`)
            .set("Cookie", recipientCookie)
        ).status
      ).toBe(403);
    });

    it("8: records expiration configured, changed, and expired-access-denied audit events in tamper-evident chain", async () => {
      const app = createApp();
      setClockForTests(() => T_AFTER);

      const auditRes = await request(app)
        .get(`/api/documents/${expiringDocId}/audit?pageSize=50`)
        .set("Cookie", ownerCookie);
      expect(auditRes.status).toBe(200);

      const items = auditRes.body.items as Array<{
        action: AuditAction;
        documentId: string;
        metadata: Record<string, unknown> | null;
      }>;
      const actions = items.map((i) => i.action);

      expect(actions).toContain(AuditAction.SHARE_EXPIRATION_SET);
      expect(actions).toContain(AuditAction.SHARE_EXPIRATION_UPDATED);
      expect(actions).toContain(AuditAction.ACCESS_DENIED_EXPIRED);

      const expiredDenyEntry = items.find(
        (i) => i.action === AuditAction.ACCESS_DENIED_EXPIRED
      );
      expect(expiredDenyEntry?.metadata?.shareId).toBe(expiringShareId);
      expect(expiredDenyEntry?.metadata?.expiresAt).toBe(T_EXP.toISOString());

      // Full SHA-256 hash chain must remain valid
      const verifyRes = await request(app)
        .get("/api/admin/audit/verify")
        .set("Cookie", adminCookie);
      expect(verifyRes.status).toBe(200);
      expect(verifyRes.body.valid).toBe(true);
    });
  }
);
