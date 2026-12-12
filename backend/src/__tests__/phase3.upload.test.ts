import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../app.js";
import { resetEnvCacheForTests } from "../config/env.js";
import { disconnectPrisma, getPrisma } from "../db/prisma.js";
import {
  deletePrivateObject,
  generatePrivateObjectKey,
} from "../services/storageService.js";
import {
  sanitizeOriginalFilename,
  validateUploadedFile,
} from "../validation/fileValidation.js";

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

// Minimal valid PDF and PNG headers for magic-byte inspection
const VALID_PDF_BUFFER = Buffer.from(
  "%PDF-1.4\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF\n",
  "utf-8"
);
const VALID_PNG_BUFFER = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49,
  0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06,
  0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4, 0x89,
]);

describe("Phase 3: File Validation, Path Traversal & Private Storage Keys", () => {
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

  it("rejects path traversal and null bytes in filenames", () => {
    expect(() => sanitizeOriginalFilename("../secret.pdf")).toThrow(/traversal/i);
    expect(() => sanitizeOriginalFilename("..\\..\\etc\\passwd")).toThrow(/traversal/i);
    expect(() => sanitizeOriginalFilename("folder/doc.pdf")).toThrow(/traversal/i);
    expect(() => sanitizeOriginalFilename("doc\0.pdf")).toThrow(/null byte/i);
    expect(sanitizeOriginalFilename("  Q4-Audit-Report.pdf  ")).toBe(
      "Q4-Audit-Report.pdf"
    );
  });

  it("rejects executable, HTML, and SVG extensions", async () => {
    for (const badName of ["xss.html", "payload.svg", "malware.exe", "script.js"]) {
      await expect(
        validateUploadedFile({
          originalname: badName,
          mimetype: "text/plain",
          buffer: Buffer.from("<script>alert(1)</script>"),
          maxSizeBytes: 1024 * 1024,
        })
      ).rejects.toMatchObject({ statusCode: 400 });
    }
  });

  it("detects spoofed extensions using magic-byte signature verification", async () => {
    // PDF bytes disguised as .png
    await expect(
      validateUploadedFile({
        originalname: "fake-image.png",
        mimetype: "image/png",
        buffer: VALID_PDF_BUFFER,
        maxSizeBytes: 1024 * 1024,
      })
    ).rejects.toMatchObject({ statusCode: 400, code: "MIME_MISMATCH" });

    // PNG bytes disguised as .txt
    await expect(
      validateUploadedFile({
        originalname: "fake-notes.txt",
        mimetype: "text/plain",
        buffer: VALID_PNG_BUFFER,
        maxSizeBytes: 1024 * 1024,
      })
    ).rejects.toMatchObject({ statusCode: 400, code: "MIME_MISMATCH" });

    // Invalid JSON content
    await expect(
      validateUploadedFile({
        originalname: "broken.json",
        mimetype: "application/json",
        buffer: Buffer.from("{not valid json"),
        maxSizeBytes: 1024 * 1024,
      })
    ).rejects.toMatchObject({ statusCode: 400, code: "INVALID_FILE_CONTENT" });
  });

  it("rejects empty and oversized files", async () => {
    await expect(
      validateUploadedFile({
        originalname: "empty.txt",
        mimetype: "text/plain",
        buffer: Buffer.alloc(0),
        maxSizeBytes: 1024 * 1024,
      })
    ).rejects.toMatchObject({ statusCode: 400, code: "EMPTY_FILE" });

    await expect(
      validateUploadedFile({
        originalname: "huge.txt",
        mimetype: "text/plain",
        buffer: Buffer.alloc(2048, 0x41),
        maxSizeBytes: 1024,
      })
    ).rejects.toMatchObject({ statusCode: 413, code: "FILE_TOO_LARGE" });
  });

  it("accepts valid PDF, PNG, and UTF-8 JSON/TXT files and computes SHA-256", async () => {
    const pdfRes = await validateUploadedFile({
      originalname: "contract.pdf",
      mimetype: "application/octet-stream", // even if client lies, magic bytes verify PDF
      buffer: VALID_PDF_BUFFER,
      maxSizeBytes: 1024 * 1024,
    });
    expect(pdfRes.mimeType).toBe("application/pdf");
    expect(pdfRes.sha256Checksum).toHaveLength(64);

    const pngRes = await validateUploadedFile({
      originalname: "diagram.png",
      mimetype: "image/png",
      buffer: VALID_PNG_BUFFER,
      maxSizeBytes: 1024 * 1024,
    });
    expect(pngRes.mimeType).toBe("image/png");

    const jsonRes = await validateUploadedFile({
      originalname: "config.json",
      mimetype: "application/json",
      buffer: Buffer.from('{"vault":"ciphernest"}'),
      maxSizeBytes: 1024 * 1024,
    });
    expect(jsonRes.mimeType).toBe("application/json");
  });

  it("generates unpredictable private object keys independent of user filenames", () => {
    const key1 = generatePrivateObjectKey();
    const key2 = generatePrivateObjectKey();
    expect(key1).toMatch(/^vault\/\d{8}\/[0-9a-f-]{36}-[0-9a-f]{32}$/);
    expect(key1).not.toBe(key2);
  });

  it("denies unauthenticated document upload and owned listing", async () => {
    const app = createApp();
    const uploadRes = await request(app).post("/api/documents/upload");
    expect(uploadRes.status).toBe(401);

    const listRes = await request(app).get("/api/documents/owned");
    expect(listRes.status).toBe(401);
  });
});

describe.runIf(runLiveSupabaseTests)(
  "Phase 3 Live Integration: Authenticated Private Upload to Supabase Storage + PostgreSQL",
  () => {
    const testEmail = `phase3-${Date.now()}@ciphernest.test`;
    const password = "Str0ng!Password99";
    let uploadedObjectKey: string | null = null;
    let uploadedDocId: string | null = null;

    beforeAll(() => {
      if (process.env.TEST_DATABASE_URL) {
        process.env.DATABASE_URL = process.env.TEST_DATABASE_URL;
      }
      process.env.NODE_ENV = "test";
      process.env.COOKIE_SECURE = "false";
      resetEnvCacheForTests();
    });

    afterAll(async () => {
      if (uploadedObjectKey) {
        await deletePrivateObject(uploadedObjectKey).catch(() => undefined);
      }
      await disconnectPrisma();
    });

    it("uploads a valid PDF privately, hides objectKey in API response, and lists it under owned", async () => {
      const app = createApp();
      const regRes = await request(app).post("/api/auth/register").send({
        name: "Uploader",
        email: testEmail,
        password,
      });
      expect(regRes.status).toBe(201);
      const cookie = (regRes.headers["set-cookie"]?.[0] ?? "").split(";")[0]!;
      const csrfToken = regRes.body.csrfToken as string;

      const uploadRes = await request(app)
        .post("/api/documents/upload")
        .set("Cookie", cookie)
        .set("X-CSRF-Token", csrfToken)
        .attach("file", VALID_PDF_BUFFER, "confidential.pdf");

      expect(uploadRes.status).toBe(201);
      expect(uploadRes.body.document.originalFilename).toBe("confidential.pdf");
      expect(uploadRes.body.document.mimeType).toBe("application/pdf");
      expect(uploadRes.body.document.objectKey).toBeUndefined();

      uploadedDocId = uploadRes.body.document.id as string;
      const dbDoc = await getPrisma().document.findUniqueOrThrow({
        where: { id: uploadedDocId },
      });
      uploadedObjectKey = dbDoc.objectKey;

      const ownedRes = await request(app)
        .get("/api/documents/owned")
        .set("Cookie", cookie);
      expect(ownedRes.status).toBe(200);
      expect(ownedRes.body.items).toHaveLength(1);
    });
  }
);
