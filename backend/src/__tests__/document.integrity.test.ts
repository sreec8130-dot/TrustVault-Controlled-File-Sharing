import { AuditAction, Role } from "@prisma/client";
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../app.js";
import { resetEnvCacheForTests } from "../config/env.js";
import { disconnectPrisma, getPrisma } from "../db/prisma.js";
import { verifyBufferSha256 } from "../services/documentService.js";
import {
  deletePrivateObject,
  putPrivateObject,
  resetStorageClientForTests,
} from "../services/storageService.js";
import { hashPassword, sha256Hex } from "../utils/crypto.js";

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

describe("Document SHA-256 Integrity Verification: Unit Tests", () => {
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

  it("verifies matching buffer digests and detects single-byte tampering", () => {
    const original = Buffer.from("CipherNest authentic payload");
    const expected = sha256Hex(original);

    const ok = verifyBufferSha256(original, expected);
    expect(ok.verified).toBe(true);
    expect(ok.actualSha256).toBe(expected);

    const tampered = Buffer.from("CipherNest authentic payloae");
    const fail = verifyBufferSha256(tampered, expected);
    expect(fail.verified).toBe(false);
    expect(fail.actualSha256).not.toBe(expected);
  });
});

describe.runIf(runLiveSupabaseTests)(
  "Document SHA-256 Integrity Verification: Live PostgreSQL + Supabase Storage Integration Tests",
  () => {
    const suffix = Date.now();
    const password = "Str0ng!Integrity99";
    const ownerEmail = `int-owner-${suffix}@ciphernest.test`;
    const recipientEmail = `int-rec-${suffix}@ciphernest.test`;
    const strangerEmail = `int-stranger-${suffix}@ciphernest.test`;
    const adminEmail = `int-admin-${suffix}@ciphernest.test`;

    let ownerCookie = "";
    let ownerCsrf = "";
    let recipientCookie = "";
    let strangerCookie = "";
    let adminCookie = "";

    beforeAll(async () => {
      if (process.env.TEST_DATABASE_URL) {
        process.env.DATABASE_URL = process.env.TEST_DATABASE_URL;
      }
      process.env.NODE_ENV = "test";
      process.env.COOKIE_SECURE = "false";
      resetEnvCacheForTests();
      resetStorageClientForTests();

      const app = createApp();
      const prisma = getPrisma();

      const regOwner = await request(app).post("/api/auth/register").send({
        name: "Integrity Owner",
        email: ownerEmail,
        password,
      });
      expect(regOwner.status).toBe(201);
      ownerCookie = (regOwner.headers["set-cookie"]?.[0] ?? "").split(";")[0]!;
      ownerCsrf = regOwner.body.csrfToken as string;

      const regRec = await request(app).post("/api/auth/register").send({
        name: "Integrity Recipient",
        email: recipientEmail,
        password,
      });
      expect(regRec.status).toBe(201);
      recipientCookie = (regRec.headers["set-cookie"]?.[0] ?? "").split(";")[0]!;

      const regStranger = await request(app).post("/api/auth/register").send({
        name: "Integrity Stranger",
        email: strangerEmail,
        password,
      });
      expect(regStranger.status).toBe(201);
      strangerCookie = (regStranger.headers["set-cookie"]?.[0] ?? "").split(";")[0]!;

      await prisma.user.create({
        data: {
          name: "Integrity Admin",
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
    }, 45_000);

    afterAll(async () => {
      await disconnectPrisma();
    });

    it("stores SHA-256 on upload, displays VERIFIED for valid files, and delivers exact content", async () => {
      const app = createApp();
      const prisma = getPrisma();
      const originalBytes = Buffer.from(`Verified confidential content ${suffix}`);
      const expectedDigest = sha256Hex(originalBytes);

      const uploadRes = await request(app)
        .post("/api/documents/upload")
        .set("Cookie", ownerCookie)
        .set("X-CSRF-Token", ownerCsrf)
        .attach("file", originalBytes, "verified-report.txt");

      expect(uploadRes.status).toBe(201);
      expect(uploadRes.body.document.sha256Checksum).toBe(expectedDigest);
      const docId = uploadRes.body.document.id as string;

      const dbDoc = await prisma.document.findUniqueOrThrow({ where: { id: docId } });
      expect(dbDoc.sha256Checksum).toBe(expectedDigest);

      // Share with recipient (VIEW)
      const shareRes = await request(app)
        .post(`/api/documents/${docId}/share`)
        .set("Cookie", ownerCookie)
        .set("X-CSRF-Token", ownerCsrf)
        .send({ recipientEmail, permission: "VIEW" });
      expect(shareRes.status).toBe(201);

      // Metadata reports VERIFIED for owner and authorized recipient
      const ownerMeta = await request(app)
        .get(`/api/documents/${docId}`)
        .set("Cookie", ownerCookie);
      expect(ownerMeta.status).toBe(200);
      expect(ownerMeta.body.document.integrityStatus).toBe("VERIFIED");
      expect(ownerMeta.body.document.canDownload).toBe(true);

      const recMeta = await request(app)
        .get(`/api/documents/${docId}`)
        .set("Cookie", recipientCookie);
      expect(recMeta.status).toBe(200);
      expect(recMeta.body.document.integrityStatus).toBe("VERIFIED");
      expect(recMeta.body.document.canDownload).toBe(false);

      // View and download succeed for valid file (and VIEW still cannot download)
      const viewRes = await request(app)
        .get(`/api/documents/${docId}/view`)
        .set("Cookie", recipientCookie);
      expect(viewRes.status).toBe(200);
      expect(viewRes.text).toBe(originalBytes.toString("utf8"));

      expect(
        (
          await request(app)
            .get(`/api/documents/${docId}/download`)
            .set("Cookie", recipientCookie)
        ).status
      ).toBe(403);

      const ownerDl = await request(app)
        .get(`/api/documents/${docId}/download`)
        .set("Cookie", ownerCookie);
      expect(ownerDl.status).toBe(200);
      expect(ownerDl.text).toBe(originalBytes.toString("utf8"));
    });

    it("detects tampered storage bytes, reports INTEGRITY_CHECK_FAILED in metadata, rejects view/download delivery, and preserves authorization & audit chain", async () => {
      const app = createApp();
      const prisma = getPrisma();
      const cleanBytes = Buffer.from(`Clean original file ${suffix}`);

      const uploadRes = await request(app)
        .post("/api/documents/upload")
        .set("Cookie", ownerCookie)
        .set("X-CSRF-Token", ownerCsrf)
        .attach("file", cleanBytes, "tamper-target.txt");
      expect(uploadRes.status).toBe(201);
      const docId = uploadRes.body.document.id as string;

      // Share with recipient (DOWNLOAD)
      const shareRes = await request(app)
        .post(`/api/documents/${docId}/share`)
        .set("Cookie", ownerCookie)
        .set("X-CSRF-Token", ownerCsrf)
        .send({ recipientEmail, permission: "DOWNLOAD" });
      expect(shareRes.status).toBe(201);

      // Simulate tampering in private object storage (replace bytes at same objectKey)
      const dbDoc = await prisma.document.findUniqueOrThrow({ where: { id: docId } });
      const tamperedBytes = Buffer.from(`TAMPERED MALICIOUS CONTENT ${suffix}`);
      await deletePrivateObject(dbDoc.objectKey);
      await putPrivateObject({
        objectKey: dbDoc.objectKey,
        body: tamperedBytes,
        contentType: dbDoc.mimeType,
        sha256Checksum: sha256Hex(tamperedBytes),
      });

      // Unauthorized stranger STILL gets 403 FORBIDDEN (auth runs before storage integrity check)
      expect(
        (
          await request(app)
            .get(`/api/documents/${docId}`)
            .set("Cookie", strangerCookie)
        ).status
      ).toBe(403);

      // Metadata reports INTEGRITY_CHECK_FAILED and disables download
      const metaRes = await request(app)
        .get(`/api/documents/${docId}`)
        .set("Cookie", ownerCookie);
      expect(metaRes.status).toBe(200);
      expect(metaRes.body.document.integrityStatus).toBe("INTEGRITY_CHECK_FAILED");
      expect(metaRes.body.document.canDownload).toBe(false);

      // Delivery via /view and /download MUST be rejected (409) with zero tampered bytes
      const ownerView = await request(app)
        .get(`/api/documents/${docId}/view`)
        .set("Cookie", ownerCookie);
      expect(ownerView.status).toBe(409);
      expect(ownerView.body.code).toBe("INTEGRITY_CHECK_FAILED");
      expect(ownerView.text).not.toContain("TAMPERED MALICIOUS CONTENT");

      const ownerDl = await request(app)
        .get(`/api/documents/${docId}/download`)
        .set("Cookie", ownerCookie);
      expect(ownerDl.status).toBe(409);
      expect(ownerDl.body.code).toBe("INTEGRITY_CHECK_FAILED");
      expect(ownerDl.text).not.toContain("TAMPERED MALICIOUS CONTENT");

      const recDl = await request(app)
        .get(`/api/documents/${docId}/download`)
        .set("Cookie", recipientCookie);
      expect(recDl.status).toBe(409);
      expect(recDl.body.code).toBe("INTEGRITY_CHECK_FAILED");

      // Audit log records INTEGRITY_CHECK_FAILED and NO successful VIEW/DOWNLOAD
      const auditRes = await request(app)
        .get(`/api/documents/${docId}/audit?pageSize=50`)
        .set("Cookie", ownerCookie);
      expect(auditRes.status).toBe(200);
      const actions = (auditRes.body.items as Array<{ action: AuditAction }>).map(
        (i) => i.action
      );
      expect(actions).toContain(AuditAction.INTEGRITY_CHECK_FAILED);
      expect(actions).not.toContain(AuditAction.VIEW);
      expect(actions).not.toContain(AuditAction.DOWNLOAD);

      // Full SHA-256 audit hash chain verifies intact
      const verifyRes = await request(app)
        .get("/api/admin/audit/verify")
        .set("Cookie", adminCookie);
      expect(verifyRes.status).toBe(200);
      expect(verifyRes.body.valid).toBe(true);
    });
  }
);
