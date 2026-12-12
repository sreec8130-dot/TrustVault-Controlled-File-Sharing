import { Role } from "@prisma/client";
import express from "express";
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../app.js";
import { resetEnvCacheForTests } from "../config/env.js";
import { disconnectPrisma, getPrisma } from "../db/prisma.js";
import { requireRole } from "../middleware/authMiddleware.js";
import { requireCsrf } from "../middleware/csrfMiddleware.js";
import {
  generateOpaqueToken,
  hashPassword,
  sha256Hex,
  timingSafeEqualHex,
  verifyPassword,
} from "../utils/crypto.js";
import {
  registerSchema,
  updateProfileSchema,
  updateUserRoleSchema,
} from "../validation/authSchemas.js";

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
  SUPABASE_URL: "https://example.supabase.co",
  SUPABASE_SECRET_KEY: "test-supabase-secret-key",
  SUPABASE_BUCKET: "ciphernest-private",
  MAX_UPLOAD_SIZE_BYTES: "10485760",
};

const runLiveDbTests =
  process.env.RUN_SUPABASE_INTEGRATION_TESTS === "true" ||
  Boolean(process.env.TEST_DATABASE_URL);

describe("Phase 2: Authentication, Sessions, CSRF & Rate Limiting", () => {
  const originalEnv = { ...process.env };

  beforeAll(() => {
    if (!runLiveDbTests) {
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

  it("hashes passwords with Argon2id and rejects incorrect passwords", async () => {
    const plain = "Sup3r$ecurePassw0rd!";
    const hashed = await hashPassword(plain);

    expect(hashed).toMatch(/^\$argon2id\$/);
    expect(hashed).not.toContain(plain);
    await expect(verifyPassword(hashed, plain)).resolves.toBe(true);
    await expect(verifyPassword(hashed, "WrongPassword123!")).resolves.toBe(false);
    await expect(verifyPassword("malformed-hash", plain)).resolves.toBe(false);
  });

  it("performs constant-time hex comparison and CSPRNG token generation", () => {
    const tokenA = generateOpaqueToken(32);
    const tokenB = generateOpaqueToken(32);
    expect(tokenA).toHaveLength(64);
    expect(tokenA).not.toBe(tokenB);
    expect(timingSafeEqualHex(tokenA, tokenA)).toBe(true);
    expect(timingSafeEqualHex(tokenA, tokenB)).toBe(false);
    expect(timingSafeEqualHex("", "")).toBe(false);
  });

  it("rejects client-supplied role escalation on registration and profile updates", () => {
    const regWithRole = registerSchema.safeParse({
      name: "Attacker",
      email: "attacker@example.com",
      password: "Str0ng!Password99",
      role: "ADMIN",
    });
    expect(regWithRole.success).toBe(false);

    const weakPwd = registerSchema.safeParse({
      name: "User",
      email: "user@example.com",
      password: "password123",
    });
    expect(weakPwd.success).toBe(false);

    const profileWithRole = updateProfileSchema.safeParse({
      name: "Legit Name",
      role: "ADMIN",
    });
    expect(profileWithRole.success).toBe(false);

    const validRoleUpdate = updateUserRoleSchema.safeParse({ role: "ADMIN" });
    expect(validRoleUpdate.success).toBe(true);
  });

  it("denies unauthenticated access to protected auth, user, and admin endpoints", async () => {
    const app = createApp();

    const meRes = await request(app).get("/api/auth/me");
    expect(meRes.status).toBe(401);

    const profileRes = await request(app).get("/api/users/me");
    expect(profileRes.status).toBe(401);

    const adminRes = await request(app).get("/api/admin/users");
    expect(adminRes.status).toBe(401);
  });

  it("rejects registration payload containing role=ADMIN with HTTP 400", async () => {
    const app = createApp();
    const res = await request(app).post("/api/auth/register").send({
      name: "Mallory",
      email: "mallory@example.com",
      password: "Str0ng!Password99",
      role: "ADMIN",
    });
    expect(res.status).toBe(400);
  });

  it("blocks cross-origin auth requests with HTTP 403", async () => {
    const app = createApp();
    const res = await request(app)
      .post("/api/auth/login")
      .set("Origin", "https://evil-attacker.example")
      .send({
        email: "alice@example.com",
        password: "Str0ng!Password99",
      });
    expect(res.status).toBe(403);
    expect(res.body.error).toMatch(/Origin/i);
  });

  it("enforces login rate limiting and returns HTTP 429 after threshold", async () => {
    const app = createApp({ loginRateLimitMax: 2 });

    const r1 = await request(app).post("/api/auth/login").send({ email: "bad" });
    const r2 = await request(app).post("/api/auth/login").send({ email: "bad" });
    const r3 = await request(app).post("/api/auth/login").send({ email: "bad" });

    expect(r1.status).toBe(400);
    expect(r2.status).toBe(400);
    expect(r3.status).toBe(429);
  });

  it("enforces requireCsrf and requireRole middleware strictly", async () => {
    const testApp = express();
    testApp.use(express.json());
    testApp.use((req, _res, next) => {
      req.auth = {
        user: {
          id: "11111111-1111-4111-8111-111111111111",
          email: "user@example.com",
          name: "User",
          role: Role.USER,
          isActive: true,
          createdAt: new Date(),
        },
        session: {
          id: "22222222-2222-4222-8222-222222222222",
          userId: "11111111-1111-4111-8111-111111111111",
          csrfSecret: "expected-csrf-secret-token-value-123456",
          expiresAt: new Date(Date.now() + 60_000),
        },
      };
      next();
    });

    testApp.post("/mutate", requireCsrf, (_req, res) => res.json({ ok: true }));
    testApp.get("/admin", requireRole(Role.ADMIN), (_req, res) =>
      res.json({ ok: true })
    );

    const noCsrf = await request(testApp).post("/mutate").send({});
    expect(noCsrf.status).toBe(403);

    const badCsrf = await request(testApp)
      .post("/mutate")
      .set("X-CSRF-Token", "wrong-token")
      .send({});
    expect(badCsrf.status).toBe(403);

    const goodCsrf = await request(testApp)
      .post("/mutate")
      .set("X-CSRF-Token", "expected-csrf-secret-token-value-123456")
      .send({});
    expect(goodCsrf.status).toBe(200);

    const nonAdmin = await request(testApp).get("/admin");
    expect(nonAdmin.status).toBe(403);
  });
});

describe.runIf(runLiveDbTests)(
  "Phase 2 DB Integration: Real PostgreSQL Auth & Sessions",
  () => {
    const testEmail = `phase2-${Date.now()}@ciphernest.test`;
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

    it("registers, sets HttpOnly SameSite=Strict cookie, rotates session on login, enforces CSRF, and destroys session on logout", async () => {
      const app = createApp();
      const regRes = await request(app).post("/api/auth/register").send({
        name: "Phase2 User",
        email: testEmail,
        password,
      });
      expect(regRes.status).toBe(201);
      expect(regRes.body.user.role).toBe("USER");
      const setCookie = regRes.headers["set-cookie"]?.[0] ?? "";
      expect(setCookie).toContain("HttpOnly");
      expect(setCookie).toContain("SameSite=Strict");

      const firstCookie = setCookie.split(";")[0]!;

      // Login while holding old cookie must rotate session and invalidate old cookie
      const loginRes = await request(app)
        .post("/api/auth/login")
        .set("Cookie", firstCookie)
        .send({ email: testEmail, password });
      expect(loginRes.status).toBe(200);

      const secondCookie = (loginRes.headers["set-cookie"]?.[0] ?? "").split(";")[0]!;
      expect(secondCookie).not.toBe(firstCookie);

      const oldCookieCheck = await request(app)
        .get("/api/auth/me")
        .set("Cookie", firstCookie);
      expect(oldCookieCheck.status).toBe(401);

      const newCookieCheck = await request(app)
        .get("/api/auth/me")
        .set("Cookie", secondCookie);
      expect(newCookieCheck.status).toBe(200);
      const csrfToken = newCookieCheck.body.csrfToken as string;

      // Logout without CSRF fails
      const badLogout = await request(app)
        .post("/api/auth/logout")
        .set("Cookie", secondCookie);
      expect(badLogout.status).toBe(403);

      // Logout with CSRF succeeds and invalidates session
      const goodLogout = await request(app)
        .post("/api/auth/logout")
        .set("Cookie", secondCookie)
        .set("X-CSRF-Token", csrfToken);
      expect(goodLogout.status).toBe(200);

      const afterLogout = await request(app)
        .get("/api/auth/me")
        .set("Cookie", secondCookie);
      expect(afterLogout.status).toBe(401);

      // Expired session check
      const prisma = getPrisma();
      const user = await prisma.user.findUniqueOrThrow({ where: { email: testEmail } });
      const rawExpired = generateOpaqueToken(32);
      await prisma.session.create({
        data: {
          tokenHash: sha256Hex(rawExpired),
          userId: user.id,
          csrfSecret: generateOpaqueToken(32),
          expiresAt: new Date(Date.now() - 10_000),
        },
      });
      const expiredRes = await request(app)
        .get("/api/auth/me")
        .set("Cookie", `cn_session=${rawExpired}`);
      expect(expiredRes.status).toBe(401);
    });
  }
);
