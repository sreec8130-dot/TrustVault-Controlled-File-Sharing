import type { NextFunction, Request, Response } from "express";
import { getEnv } from "../config/env.js";
import { timingSafeEqualHex } from "../utils/crypto.js";

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
const DEV_LOCALHOST_VITE_ORIGIN = /^http:\/\/(localhost|127\.0\.0\.1):517\d$/;

export function isAllowedOrigin(origin: string): boolean {
  const env = getEnv();
  if (origin === env.FRONTEND_ORIGIN) {
    return true;
  }
  if (env.NODE_ENV === "development" && DEV_LOCALHOST_VITE_ORIGIN.test(origin)) {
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
