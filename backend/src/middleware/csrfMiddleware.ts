import type { NextFunction, Request, Response } from "express";
import { getEnv, parseOriginList } from "../config/env.js";
import { timingSafeEqualHex } from "../utils/crypto.js";

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
const DEV_LOCALHOST_VITE_ORIGIN =
  /^http:\/\/(localhost|127\.0\.0\.1):(3000|4000|4173|517\d)$/i;
const DEPLOYED_ALLOWED_ORIGINS = [
  "https://trust-vault-controlled-file-sharing.vercel.app",
  "https://trustvault-controlled-file-sharing.onrender.com",
];
const VERCEL_PROJECT_PREVIEW_ORIGIN =
  /^https:\/\/trust-vault-controlled-file-sharing(?:-[a-z0-9-]+)?\.vercel\.app$/i;

export function normalizeOrigin(origin: string): string {
  return origin.trim().replace(/\/+$/, "");
}

export function getConfiguredAllowedOrigins(): string[] {
  const env = getEnv();
  const configured = [
    ...parseOriginList(env.FRONTEND_ORIGIN),
    ...(env.CORS_ORIGINS ? parseOriginList(env.CORS_ORIGINS) : []),
  ];

  if (env.NODE_ENV === "production") {
    configured.push(...DEPLOYED_ALLOWED_ORIGINS);
  }

  return Array.from(new Set(configured));
}

export function getCspFrameAncestors(): string[] {
  return ["'self'", ...getConfiguredAllowedOrigins()];
}

export function isAllowedOrigin(origin: string): boolean {
  const env = getEnv();
  const normalized = normalizeOrigin(origin);

  if (getConfiguredAllowedOrigins().includes(normalized)) {
    return true;
  }

  if (
    env.NODE_ENV === "production" &&
    VERCEL_PROJECT_PREVIEW_ORIGIN.test(normalized)
  ) {
    return true;
  }

  if (
    env.NODE_ENV !== "production" &&
    DEV_LOCALHOST_VITE_ORIGIN.test(normalized)
  ) {
    return true;
  }

  return false;
}

export function requireCsrf(req: Request, res: Response, next: NextFunction): void {
  if (SAFE_METHODS.has(req.method.toUpperCase())) {
    next();
    return;
  }

  if (!req.auth) {
    res.status(401).json({ error: "Authentication required" });
    return;
  }

  const tokenHeader = req.get("x-csrf-token");
  if (!tokenHeader || !timingSafeEqualHex(tokenHeader, req.auth.session.csrfSecret)) {
    res.status(403).json({ error: "Invalid or missing CSRF token" });
    return;
  }

  next();
}

export function requireAllowedOrigin(
  req: Request,
  res: Response,
  next: NextFunction
): void {
  if (SAFE_METHODS.has(req.method.toUpperCase())) {
    next();
    return;
  }

  const origin = req.get("origin");
  if (!origin) {
    // Non-browser clients (e.g., Supertest / curl) omit Origin; browser cross-site requests include it.
    next();
    return;
  }

  if (!isAllowedOrigin(origin)) {
    res.status(403).json({ error: "Origin not permitted" });
    return;
  }

  next();
}
