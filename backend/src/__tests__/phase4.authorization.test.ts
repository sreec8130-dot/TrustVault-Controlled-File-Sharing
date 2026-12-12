import { Role, SharePermission } from "@prisma/client";
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../app.js";
import { resetEnvCacheForTests } from "../config/env.js";
import { disconnectPrisma, getPrisma } from "../db/prisma.js";
import {
  evaluateDocumentPolicy,
  type DocumentOperation,
} from "../services/authorizationService.js";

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

const ALL_OPS: DocumentOperation[] = [
  "READ_METADATA",
  "VIEW_DOCUMENT",
  "DOWNLOAD_DOCUMENT",
  "MANAGE_SHARES",
  "DELETE_DOCUMENT",
  "READ_AUDIT",
];

describe("Phase 4: Centralized Deny-By-Default Authorization & Viewing", () => {
  const originalEnv = { ...process.env };
  const ownerId = "11111111-1111-4111-8111-111111111111";
  const recipientId = "22222222-2222-4222-8222-222222222222";
  const strangerId = "33333333-3333-4333-8333-333333333333";
  const adminId = "44444444-4444-4444-8444-444444444444";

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

  it("grants owner full operations on non-deleted documents", () => {
    for (const op of ALL_OPS) {
      const res = evaluateDocumentPolicy({
        user: { id: ownerId, role: Role.USER, isActive: true },
        document: { ownerId, deletedAt: null },
        activeShare: null,
        operation: op,
      });
      expect(res.allowed).toBe(true);
      expect(res.effectiveAccess).toBe("OWNER");
    }
  });

  it("enforces strict VIEW permission boundaries", () => {
    const share = {
      permission: SharePermission.VIEW,
      isActive: true,
      revokedAt: null,
    };

    expect(
      evaluateDocumentPolicy({
        user: { id: recipientId, role: Role.USER, isActive: true },
        document: { ownerId, deletedAt: null },
        activeShare: share,
        operation: "VIEW_DOCUMENT",
      }).allowed
    ).toBe(true);

    for (const deniedOp of [
      "DOWNLOAD_DOCUMENT",
      "MANAGE_SHARES",
      "DELETE_DOCUMENT",
      "READ_AUDIT",
    ] as DocumentOperation[]) {
      expect(
        evaluateDocumentPolicy({
          user: { id: recipientId, role: Role.USER, isActive: true },
          document: { ownerId, deletedAt: null },
          activeShare: share,
          operation: deniedOp,
        }).allowed
      ).toBe(false);
    }
  });

  it("enforces DOWNLOAD permission without granting owner management or audit access", () => {
    const share = {
      permission: SharePermission.DOWNLOAD,
      isActive: true,
      revokedAt: null,
    };

    expect(
      evaluateDocumentPolicy({
        user: { id: recipientId, role: Role.USER, isActive: true },
        document: { ownerId, deletedAt: null },
        activeShare: share,
        operation: "VIEW_DOCUMENT",
      }).allowed
    ).toBe(true);

    expect(
      evaluateDocumentPolicy({
        user: { id: recipientId, role: Role.USER, isActive: true },
        document: { ownerId, deletedAt: null },
        activeShare: share,
        operation: "DOWNLOAD_DOCUMENT",
      }).allowed
    ).toBe(true);

    for (const deniedOp of [
      "MANAGE_SHARES",
      "DELETE_DOCUMENT",
      "READ_AUDIT",
    ] as DocumentOperation[]) {
      expect(
        evaluateDocumentPolicy({
          user: { id: recipientId, role: Role.USER, isActive: true },
          document: { ownerId, deletedAt: null },
          activeShare: share,
          operation: deniedOp,
        }).allowed
      ).toBe(false);
    }
  });

  it("denies revoked shares, unauthorized strangers, deleted docs, and inactive users", () => {
    // Revoked share
    for (const op of ALL_OPS) {
      expect(
        evaluateDocumentPolicy({
          user: { id: recipientId, role: Role.USER, isActive: true },
          document: { ownerId, deletedAt: null },
          activeShare: {
            permission: SharePermission.DOWNLOAD,
            isActive: false,
            revokedAt: new Date(),
          },
          operation: op,
        }).allowed
      ).toBe(false);

      // Unauthorized user C
      expect(
        evaluateDocumentPolicy({
          user: { id: strangerId, role: Role.USER, isActive: true },
          document: { ownerId, deletedAt: null },
          activeShare: null,
          operation: op,
        }).allowed
      ).toBe(false);

      // Deleted doc blocks normal access/mutations even for owner;
      // only READ_AUDIT remains allowed for owner/admin to preserve audit history.
      const expectedForDeletedOwner = op === "READ_AUDIT";
      expect(
        evaluateDocumentPolicy({
          user: { id: ownerId, role: Role.USER, isActive: true },
          document: { ownerId, deletedAt: new Date() },
          activeShare: null,
          operation: op,
        }).allowed
      ).toBe(expectedForDeletedOwner);

      // Inactive owner account
      expect(
        evaluateDocumentPolicy({
          user: { id: ownerId, role: Role.USER, isActive: false },
          document: { ownerId, deletedAt: null },
          activeShare: null,
          operation: op,
        }).allowed
      ).toBe(false);
    }
  });

  it("enforces least-privilege admin policy (audit/governance allowed, unshared content view denied)", () => {
    expect(
      evaluateDocumentPolicy({
        user: { id: adminId, role: Role.ADMIN, isActive: true },
        document: { ownerId, deletedAt: null },
        activeShare: null,
        operation: "READ_AUDIT",
      }).allowed
    ).toBe(true);

    expect(
      evaluateDocumentPolicy({
        user: { id: adminId, role: Role.ADMIN, isActive: true },
        document: { ownerId, deletedAt: null },
        activeShare: null,
        operation: "VIEW_DOCUMENT",
      }).allowed
    ).toBe(false);

    expect(
      evaluateDocumentPolicy({
        user: { id: adminId, role: Role.ADMIN, isActive: true },
        document: { ownerId, deletedAt: null },
        activeShare: null,
        operation: "DOWNLOAD_DOCUMENT",
      }).allowed
    ).toBe(false);
  });

  it("rejects unauthenticated access to document view, download, metadata, and delete endpoints", async () => {
    const app = createApp();
    const fakeId = "11111111-1111-4111-8111-111111111111";

    expect((await request(app).get(`/api/documents/${fakeId}`)).status).toBe(401);
    expect((await request(app).get(`/api/documents/${fakeId}/view`)).status).toBe(401);
    expect((await request(app).get(`/api/documents/${fakeId}/download`)).status).toBe(
      401
    );
    expect((await request(app).delete(`/api/documents/${fakeId}`)).status).toBe(401);
  });
});

describe.runIf(runLiveSupabaseTests)(
  "Phase 4 Live Integration: Document Streaming, Unauthorized Rejection & Soft Delete",
  () => {
    const ownerEmail = `p4-owner-${Date.now()}@ciphernest.test`;
    const otherEmail = `p4-other-${Date.now()}@ciphernest.test`;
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

    it("streams private content to owner with no-store headers, blocks User C, and blocks access after delete", async () => {
      const app = createApp();

      const ownerReg = await request(app).post("/api/auth/register").send({
        name: "Owner A",
        email: ownerEmail,
        password,
      });
      const ownerCookie = (ownerReg.headers["set-cookie"]?.[0] ?? "").split(";")[0]!;
      const ownerCsrf = ownerReg.body.csrfToken as string;

      const otherReg = await request(app).post("/api/auth/register").send({
        name: "Stranger C",
        email: otherEmail,
        password,
      });
      const otherCookie = (otherReg.headers["set-cookie"]?.[0] ?? "").split(";")[0]!;

      const uploadRes = await request(app)
        .post("/api/documents/upload")
        .set("Cookie", ownerCookie)
        .set("X-CSRF-Token", ownerCsrf)
        .attach("file", Buffer.from("top-secret-text"), "secret.txt");
      expect(uploadRes.status).toBe(201);
      docId = uploadRes.body.document.id as string;

      // Owner can view & download with strict cache/security headers
      const viewRes = await request(app)
        .get(`/api/documents/${docId}/view`)
        .set("Cookie", ownerCookie);
      expect(viewRes.status).toBe(200);
      expect(viewRes.headers["cache-control"]).toContain("no-store");
      expect(viewRes.headers["x-content-type-options"]).toBe("nosniff");
      expect(viewRes.text).toBe("top-secret-text");

      const dlRes = await request(app)
        .get(`/api/documents/${docId}/download`)
        .set("Cookie", ownerCookie);
      expect(dlRes.status).toBe(200);
      expect(dlRes.headers["content-disposition"]).toContain("attachment");

      // Stranger C denied everywhere
      expect(
        (await request(app).get(`/api/documents/${docId}`).set("Cookie", otherCookie))
          .status
      ).toBe(403);
      expect(
        (
          await request(app)
            .get(`/api/documents/${docId}/view`)
            .set("Cookie", otherCookie)
        ).status
      ).toBe(403);
      expect(
        (
          await request(app)
            .get(`/api/documents/${docId}/download`)
            .set("Cookie", otherCookie)
        ).status
      ).toBe(403);

      // Owner deletes document -> 404 thereafter
      const delRes = await request(app)
        .delete(`/api/documents/${docId}`)
        .set("Cookie", ownerCookie)
        .set("X-CSRF-Token", ownerCsrf);
      expect(delRes.status).toBe(200);

      expect(
        (
          await request(app)
            .get(`/api/documents/${docId}/view`)
            .set("Cookie", ownerCookie)
        ).status
      ).toBe(404);
    });
  }
);
