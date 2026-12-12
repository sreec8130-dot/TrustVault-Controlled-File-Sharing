import fs from "node:fs";
import path from "node:path";
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../app.js";
import { getEnv, parseEnv, resetEnvCacheForTests } from "../config/env.js";
import { disconnectPrisma, getPrisma } from "../db/prisma.js";
import {
  generatePrivateObjectKey,
  getPrivateObjectStream,
  resetStorageClientForTests,
} from "../services/storageService.js";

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

describe("Supabase Private Storage Security Invariants", () => {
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
    resetStorageClientForTests();
  });

  afterAll(async () => {
    await disconnectPrisma();
    process.env = originalEnv;
    resetEnvCacheForTests();
    resetStorageClientForTests();
  });

  it("requires SUPABASE_URL and SUPABASE_SECRET_KEY and defaults bucket to ciphernest-private", () => {
    const parsed = parseEnv({
      ...VALID_TEST_ENV,
      SUPABASE_BUCKET: undefined,
    });
    expect(parsed.SUPABASE_BUCKET).toBe("ciphernest-private");

    expect(() =>
      parseEnv({
        ...VALID_TEST_ENV,
        SUPABASE_SECRET_KEY: "",
      })
    ).toThrow(/SUPABASE_SECRET_KEY/);
  });

  it("never calls getPublicUrl or createSignedUrl in storageService and never references SUPABASE_SECRET_KEY in frontend", () => {
    const storageSrc = fs.readFileSync(
      path.resolve(process.cwd(), "src/services/storageService.ts"),
      "utf-8"
    );
    expect(storageSrc).toContain("@supabase/supabase-js");
    expect(storageSrc).not.toContain("getPublicUrl");
    expect(storageSrc).not.toContain("createSignedUrl");
    expect(storageSrc).not.toContain("createSignedUrls");

    const frontendSrcDir = path.resolve(process.cwd(), "../frontend/src");
    const walk = (dir: string): string[] => {
      const entries = fs.readdirSync(dir, { withFileTypes: true });
      return entries.flatMap((entry) => {
        const full = path.join(dir, entry.name);
        return entry.isDirectory() ? walk(full) : [full];
      });
    };

    for (const file of walk(frontendSrcDir)) {
      const content = fs.readFileSync(file, "utf-8");
      expect(content).not.toContain("SUPABASE_SECRET_KEY");
      expect(content).not.toContain("@supabase/supabase-js");
    }
  });

  it("generates unpredictable private object keys", () => {
    const k1 = generatePrivateObjectKey();
    const k2 = generatePrivateObjectKey();
    expect(k1).toMatch(/^vault\/\d{8}\/[0-9a-f-]{36}-[0-9a-f]{32}$/);
    expect(k1).not.toBe(k2);
  });
});

describe.runIf(runLiveSupabaseTests)(
  "Supabase Private Storage Live Integration: Upload, Private Access, Immediate Revocation & Deletion",
  () => {
    const suffix = Date.now();
    const password = "Str0ng!SupabaseTest99";
    const ownerEmail = `sb-owner-${suffix}@ciphernest.test`;
    const recipientEmail = `sb-recipient-${suffix}@ciphernest.test`;

    let ownerCookie = "";
    let ownerCsrf = "";
    let recipientCookie = "";
    let docId = "";
    let objectKey = "";
    let shareId = "";

    beforeAll(() => {
      if (process.env.TEST_DATABASE_URL) {
        process.env.DATABASE_URL = process.env.TEST_DATABASE_URL;
      }
      process.env.NODE_ENV = "test";
      process.env.COOKIE_SECURE = "false";
      resetEnvCacheForTests();
      resetStorageClientForTests();
    });

    afterAll(async () => {
      await disconnectPrisma();
    });

    it("stores file privately in Supabase bucket, blocks public access, enforces immediate revocation, and purges object on delete", async () => {
      const app = createApp();
      const prisma = getPrisma();
      const env = getEnv();

      // 1. Register & login Owner + Recipient
      const ownerReg = await request(app).post("/api/auth/register").send({
        name: "Supabase Owner",
        email: ownerEmail,
        password,
      });
      expect(ownerReg.status).toBe(201);
      ownerCookie = (ownerReg.headers["set-cookie"]?.[0] ?? "").split(";")[0]!;
      ownerCsrf = ownerReg.body.csrfToken as string;

      const recReg = await request(app).post("/api/auth/register").send({
        name: "Supabase Recipient",
        email: recipientEmail,
        password,
      });
      expect(recReg.status).toBe(201);
      recipientCookie = (recReg.headers["set-cookie"]?.[0] ?? "").split(";")[0]!;

      // 2. Upload confidential document via backend
      const payloadText = `CipherNest Private Supabase Payload ${suffix}`;
      const uploadRes = await request(app)
        .post("/api/documents/upload")
        .set("Cookie", ownerCookie)
        .set("X-CSRF-Token", ownerCsrf)
        .attach("file", Buffer.from(payloadText), "supabase-secret.txt");

      expect(uploadRes.status).toBe(201);
      expect(uploadRes.body.document.objectKey).toBeUndefined();
      expect(JSON.stringify(uploadRes.body)).not.toContain(env.SUPABASE_SECRET_KEY);
      docId = uploadRes.body.document.id as string;

      const dbDoc = await prisma.document.findUniqueOrThrow({ where: { id: docId } });
      objectKey = dbDoc.objectKey;

      // 3. Direct public URL fetch to Supabase Storage must fail (bucket is PRIVATE)
      const publicAttemptUrl = `${env.SUPABASE_URL.replace(/\/$/, "")}/storage/v1/object/public/${env.SUPABASE_BUCKET}/${objectKey}`;
      const publicAttempt = await fetch(publicAttemptUrl);
      expect(publicAttempt.ok).toBe(false);

      // 4. Share with Recipient (DOWNLOAD), verify authenticated view & download succeed
      const shareRes = await request(app)
        .post(`/api/documents/${docId}/share`)
        .set("Cookie", ownerCookie)
        .set("X-CSRF-Token", ownerCsrf)
        .send({ recipientEmail, permission: "DOWNLOAD" });
      expect(shareRes.status).toBe(201);
      shareId = shareRes.body.share.id as string;

      const viewRes = await request(app)
        .get(`/api/documents/${docId}/view`)
        .set("Cookie", recipientCookie);
      expect(viewRes.status).toBe(200);
      expect(viewRes.text).toBe(payloadText);

      const dlRes = await request(app)
        .get(`/api/documents/${docId}/download`)
        .set("Cookie", recipientCookie);
      expect(dlRes.status).toBe(200);
      expect(dlRes.text).toBe(payloadText);

      // 5. Revoke share -> subsequent view/download/metadata must fail immediately
      const revokeRes = await request(app)
        .delete(`/api/documents/${docId}/shares/${shareId}`)
        .set("Cookie", ownerCookie)
        .set("X-CSRF-Token", ownerCsrf);
      expect(revokeRes.status).toBe(200);

      expect(
        (
          await request(app)
            .get(`/api/documents/${docId}/view`)
            .set("Cookie", recipientCookie)
        ).status
      ).toBe(403);
      expect(
        (
          await request(app)
            .get(`/api/documents/${docId}/download`)
            .set("Cookie", recipientCookie)
        ).status
      ).toBe(403);

      // 6. Delete document -> purges object from Supabase Storage and preserves audit trail
      const delRes = await request(app)
        .delete(`/api/documents/${docId}`)
        .set("Cookie", ownerCookie)
        .set("X-CSRF-Token", ownerCsrf);
      expect(delRes.status).toBe(200);

      await expect(getPrivateObjectStream(objectKey)).rejects.toThrow(/failed/i);

      const auditRes = await request(app)
        .get(`/api/documents/${docId}/audit`)
        .set("Cookie", ownerCookie);
      expect(auditRes.status).toBe(200);
      const actions = (auditRes.body.items as Array<{ action: string }>).map(
        (i) => i.action
      );
      expect(actions).toEqual(
        expect.arrayContaining(["UPLOAD", "SHARE", "VIEW", "DOWNLOAD", "REVOKE", "DELETE"])
      );
    });
  }
);
