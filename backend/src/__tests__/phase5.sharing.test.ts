import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../app.js";
import { resetEnvCacheForTests } from "../config/env.js";
import { disconnectPrisma, getPrisma } from "../db/prisma.js";
import {
  createShareSchema,
  updateSharePermissionSchema,
} from "../validation/shareSchemas.js";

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

describe("Phase 5: Sharing Validation & Endpoint Security", () => {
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

  it("validates share permission enum strictly and rejects invalid permissions", () => {
    expect(
      createShareSchema.safeParse({
        recipientEmail: "bob@example.com",
        permission: "VIEW",
      }).success
    ).toBe(true);

    expect(
      createShareSchema.safeParse({
        recipientEmail: "bob@example.com",
        permission: "DOWNLOAD",
      }).success
    ).toBe(true);

    for (const invalidPerm of ["ADMIN", "EDIT", "WRITE", "DELETE", ""]) {
      expect(
        createShareSchema.safeParse({
          recipientEmail: "bob@example.com",
          permission: invalidPerm,
        }).success
      ).toBe(false);

      expect(
        updateSharePermissionSchema.safeParse({
          permission: invalidPerm,
        }).success
      ).toBe(false);
    }

    // Must provide exactly one recipient identifier
    expect(createShareSchema.safeParse({ permission: "VIEW" }).success).toBe(false);
    expect(
      createShareSchema.safeParse({
        recipientEmail: "bob@example.com",
        recipientId: "11111111-1111-4111-8111-111111111111",
        permission: "VIEW",
      }).success
    ).toBe(false);
  });

  it("denies unauthenticated requests to all sharing and shared-with-me routes", async () => {
    const app = createApp();
    const docId = "11111111-1111-4111-8111-111111111111";
    const shareId = "22222222-2222-4222-8222-222222222222";

    expect((await request(app).get("/api/documents/shared")).status).toBe(401);
    expect((await request(app).post(`/api/documents/${docId}/share`)).status).toBe(
      401
    );
    expect((await request(app).get(`/api/documents/${docId}/shares`)).status).toBe(
      401
    );
    expect(
      (await request(app).patch(`/api/documents/${docId}/shares/${shareId}`)).status
    ).toBe(401);
    expect(
      (await request(app).delete(`/api/documents/${docId}/shares/${shareId}`)).status
    ).toBe(401);
  });
});

describe.runIf(runLiveSupabaseTests)(
  "Phase 5 Live Integration: Sharing, Permission Escalation Prevention & Immediate Revocation",
  () => {
    const ownerEmail = `p5-owner-${Date.now()}@ciphernest.test`;
    const recipientEmail = `p5-recipient-${Date.now()}@ciphernest.test`;
    const password = "Str0ng!Password99";
    let docId: string | null = null;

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

    it("enforces VIEW vs DOWNLOAD, prevents duplicates/self-share/nonexistent users, blocks recipient mutations, and enforces immediate revocation", async () => {
      const app = createApp();

      const ownerReg = await request(app).post("/api/auth/register").send({
        name: "Owner A",
        email: ownerEmail,
        password,
      });
      const ownerCookie = (ownerReg.headers["set-cookie"]?.[0] ?? "").split(";")[0]!;
      const ownerCsrf = ownerReg.body.csrfToken as string;

      const userBReg = await request(app).post("/api/auth/register").send({
        name: "Recipient B",
        email: recipientEmail,
        password,
      });
      const userBCookie = (userBReg.headers["set-cookie"]?.[0] ?? "").split(";")[0]!;
      const userBCsrf = userBReg.body.csrfToken as string;

      const uploadRes = await request(app)
        .post("/api/documents/upload")
        .set("Cookie", ownerCookie)
        .set("X-CSRF-Token", ownerCsrf)
        .attach("file", Buffer.from("confidential-share-body"), "board.txt");
      expect(uploadRes.status).toBe(201);
      docId = uploadRes.body.document.id as string;

      // Self-share and nonexistent recipient rejected
      expect(
        (
          await request(app)
            .post(`/api/documents/${docId}/share`)
            .set("Cookie", ownerCookie)
            .set("X-CSRF-Token", ownerCsrf)
            .send({ recipientEmail: ownerEmail, permission: "VIEW" })
        ).status
      ).toBe(400);

      expect(
        (
          await request(app)
            .post(`/api/documents/${docId}/share`)
            .set("Cookie", ownerCookie)
            .set("X-CSRF-Token", ownerCsrf)
            .send({ recipientEmail: "nobody@ciphernest.test", permission: "VIEW" })
        ).status
      ).toBe(404);

      // Grant VIEW to User B
      const shareRes = await request(app)
        .post(`/api/documents/${docId}/share`)
        .set("Cookie", ownerCookie)
        .set("X-CSRF-Token", ownerCsrf)
        .send({ recipientEmail, permission: "VIEW" });
      expect(shareRes.status).toBe(201);
      const shareId = shareRes.body.share.id as string;

      // Duplicate active share blocked
      const dupRes = await request(app)
        .post(`/api/documents/${docId}/share`)
        .set("Cookie", ownerCookie)
        .set("X-CSRF-Token", ownerCsrf)
        .send({ recipientEmail, permission: "DOWNLOAD" });
      expect(dupRes.status).toBe(409);

      // User B can view, cannot download, cannot share/revoke/delete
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
      expect(
        (
          await request(app)
            .delete(`/api/documents/${docId}/shares/${shareId}`)
            .set("Cookie", userBCookie)
            .set("X-CSRF-Token", userBCsrf)
        ).status
      ).toBe(403);

      // Owner upgrades permission to DOWNLOAD -> User B can now download
      const patchRes = await request(app)
        .patch(`/api/documents/${docId}/shares/${shareId}`)
        .set("Cookie", ownerCookie)
        .set("X-CSRF-Token", ownerCsrf)
        .send({ permission: "DOWNLOAD" });
      expect(patchRes.status).toBe(200);

      expect(
        (
          await request(app)
            .get(`/api/documents/${docId}/download`)
            .set("Cookie", userBCookie)
        ).status
      ).toBe(200);

      // Owner revokes access -> User B immediately blocked everywhere
      const revokeRes = await request(app)
        .delete(`/api/documents/${docId}/shares/${shareId}`)
        .set("Cookie", ownerCookie)
        .set("X-CSRF-Token", ownerCsrf);
      expect(revokeRes.status).toBe(200);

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
        (
          await request(app)
            .get(`/api/documents/${docId}`)
            .set("Cookie", userBCookie)
        ).status
      ).toBe(403);
    });
  }
);
