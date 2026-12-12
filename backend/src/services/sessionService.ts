import type { Prisma, Role } from "@prisma/client";
import type { CookieOptions, Request } from "express";
import { getEnv } from "../config/env.js";
import { getPrisma } from "../db/prisma.js";
import { generateOpaqueToken, sha256Hex } from "../utils/crypto.js";

export const SESSION_COOKIE_NAME = "cn_session";

export interface AuthenticatedUser {
  id: string;
  email: string;
  name: string;
  role: Role;
  isActive: boolean;
  createdAt: Date;
}

export interface AuthenticatedSession {
  id: string;
  userId: string;
  csrfSecret: string;
  expiresAt: Date;
}

export interface SessionCreationResult {
  rawToken: string;
  session: AuthenticatedSession;
}

export function resolveSessionCookieSameSite(): "strict" | "lax" | "none" {
  const env = getEnv();
  if (env.COOKIE_SAME_SITE) {
    return env.COOKIE_SAME_SITE;
  }
  if (env.NODE_ENV === "production" && env.COOKIE_SECURE && !env.SERVE_FRONTEND) {
    return "none";
  }
  return "strict";
}

export function getSessionCookieOptions(): CookieOptions {
  const env = getEnv();
  return {
    httpOnly: true,
    secure: env.COOKIE_SECURE,
    sameSite: resolveSessionCookieSameSite(),
    path: "/",
    maxAge: env.SESSION_TTL_HOURS * 60 * 60 * 1000,
  };
}

export function getClearSessionCookieOptions(): CookieOptions {
  const env = getEnv();
  return {
    httpOnly: true,
    secure: env.COOKIE_SECURE,
    sameSite: resolveSessionCookieSameSite(),
    path: "/",
  };
}

export function extractClientIp(req: Request): string | null {
  const ip = req.ip || req.socket.remoteAddress || null;
  return ip ? ip.slice(0, 64) : null;
}

export function extractUserAgent(req: Request): string | null {
  const ua = req.get("user-agent");
  return ua ? ua.slice(0, 512) : null;
}

export async function createSessionInTx(
  tx: Prisma.TransactionClient,
  params: {
    userId: string;
    ipAddress: string | null;
    userAgent: string | null;
    previousRawToken?: string;
  }
): Promise<SessionCreationResult> {
  const env = getEnv();

  const rawToken = generateOpaqueToken(32);
  const tokenHash = sha256Hex(rawToken);
  const csrfSecret = generateOpaqueToken(32);
  const expiresAt = new Date(Date.now() + env.SESSION_TTL_HOURS * 60 * 60 * 1000);

  // Session fixation protection: invalidate any prior session token sent by the client.
  if (params.previousRawToken) {
    const oldTokenHash = sha256Hex(params.previousRawToken);
    await tx.session.deleteMany({
      where: { tokenHash: oldTokenHash },
    });
  }

  const session = await tx.session.create({
    data: {
      tokenHash,
      userId: params.userId,
      csrfSecret,
      ipAddress: params.ipAddress,
      userAgent: params.userAgent,
      expiresAt,
    },
    select: {
      id: true,
      userId: true,
      csrfSecret: true,
      expiresAt: true,
    },
  });

  return { rawToken, session };
}

export async function createSession(params: {
  userId: string;
  ipAddress: string | null;
  userAgent: string | null;
  previousRawToken?: string;
}): Promise<SessionCreationResult> {
  const prisma = getPrisma();
  return prisma.$transaction((tx) => createSessionInTx(tx, params));
}

export async function validateSessionToken(rawToken: string): Promise<{
  user: AuthenticatedUser;
  session: AuthenticatedSession;
} | null> {
  if (!rawToken || rawToken.length < 32) {
    return null;
  }

  const prisma = getPrisma();
  const tokenHash = sha256Hex(rawToken);

  const record = await prisma.session.findUnique({
    where: { tokenHash },
    select: {
      id: true,
      userId: true,
      csrfSecret: true,
      expiresAt: true,
      user: {
        select: {
          id: true,
          email: true,
          name: true,
          role: true,
          isActive: true,
          createdAt: true,
        },
      },
    },
  });

  if (!record) {
    return null;
  }

  if (record.expiresAt.getTime() <= Date.now()) {
    await prisma.session.deleteMany({ where: { id: record.id } });
    return null;
  }

  if (!record.user.isActive) {
    await prisma.session.deleteMany({ where: { userId: record.user.id } });
    return null;
  }

  return {
    user: record.user,
    session: {
      id: record.id,
      userId: record.userId,
      csrfSecret: record.csrfSecret,
      expiresAt: record.expiresAt,
    },
  };
}

export async function destroySessionByRawToken(rawToken: string): Promise<void> {
  if (!rawToken) return;
  const prisma = getPrisma();
  const tokenHash = sha256Hex(rawToken);
  await prisma.session.deleteMany({
    where: { tokenHash },
  });
}

export async function destroyAllSessionsForUser(userId: string): Promise<void> {
  const prisma = getPrisma();
  await prisma.session.deleteMany({
    where: { userId },
  });
}
