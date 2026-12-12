import rateLimit from "express-rate-limit";
import { getEnv } from "../config/env.js";

export function createLoginRateLimiter(overrideMax?: number) {
  const env = getEnv();
  const maxAttempts =
    overrideMax ??
    (env.NODE_ENV === "test" ? 1000 : env.LOGIN_RATE_LIMIT_MAX_ATTEMPTS);

  return rateLimit({
    windowMs: env.LOGIN_RATE_LIMIT_WINDOW_MS,
    max: maxAttempts,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
      error: "Too many authentication attempts. Please try again later.",
    },
  });
}

export function createRegisterRateLimiter(overrideMax?: number) {
  const env = getEnv();
  const maxAttempts = overrideMax ?? (env.NODE_ENV === "test" ? 1000 : 20);

  return rateLimit({
    windowMs: env.LOGIN_RATE_LIMIT_WINDOW_MS,
    max: maxAttempts,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
      error: "Too many registration attempts. Please try again later.",
    },
  });
}
