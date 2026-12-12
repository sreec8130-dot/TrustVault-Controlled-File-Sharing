import dotenv from "dotenv";
import { z } from "zod";

if (
  process.env.NODE_ENV !== "test" ||
  process.env.RUN_SUPABASE_INTEGRATION_TESTS === "true"
) {
  dotenv.config();
}

const optionalNonEmptyString = (minLen = 1) =>
  z.preprocess((val) => {
    if (typeof val === "string" && val.trim() === "") return undefined;
    return val;
  }, z.string().min(minLen).optional());

const optionalSameSite = z.preprocess((val) => {
  if (typeof val === "string") {
    const normalized = val.trim().toLowerCase();
    if (normalized === "") return undefined;
    return normalized;
  }
  return val;
}, z.enum(["strict", "lax", "none"]).optional());

export function parseOriginList(raw: string): string[] {
  return Array.from(
    new Set(
      raw
        .split(",")
        .map((item) => item.trim().replace(/\/+$/, ""))
        .filter(Boolean)
        .map((item) => {
          const parsed = new URL(item);
          if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
            throw new Error(`Unsupported origin protocol: ${item}`);
          }
          return parsed.origin;
        })
    )
  );
}

const originListSchema = z
  .string()
  .min(1, "FRONTEND_ORIGIN is required")
  .superRefine((val, ctx) => {
    const entries = val
      .split(",")
      .map((item) => item.trim())
      .filter(Boolean);
    if (entries.length === 0) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "At least one valid origin URL is required",
      });
      return;
    }
    try {
      parseOriginList(val);
    } catch {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "Must contain valid http(s) origin URL(s)",
      });
    }
  });

const booleanFromEnv = z.preprocess((val) => {
  if (typeof val === "boolean") return val;
  if (typeof val === "string") {
    const normalized = val.trim().toLowerCase();
    if (normalized === "true" || normalized === "1") return true;
    if (normalized === "false" || normalized === "0" || normalized === "") return false;
  }
  return val;
}, z.boolean());

export const envSchema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  PORT: z.coerce.number().int().min(1).max(65535).default(4000),
  FRONTEND_ORIGIN: originListSchema,
  CORS_ORIGINS: z.preprocess(
    (val) => (typeof val === "string" && val.trim() === "" ? undefined : val),
    originListSchema.optional()
  ),
  TRUST_PROXY: booleanFromEnv.default(false),
  SERVE_FRONTEND: booleanFromEnv.default(false),

  DATABASE_URL: z.string().min(1, "DATABASE_URL is required"),

  SESSION_SECRET: z
    .string()
    .min(32, "SESSION_SECRET must be at least 32 characters"),
  SESSION_TTL_HOURS: z.coerce.number().int().min(1).max(168).default(12),
  COOKIE_SECURE: booleanFromEnv.default(false),
  COOKIE_SAME_SITE: optionalSameSite,

  LOGIN_RATE_LIMIT_WINDOW_MS: z.coerce.number().int().min(1000).default(900_000),
  LOGIN_RATE_LIMIT_MAX_ATTEMPTS: z.coerce.number().int().min(1).default(10),

  // Backend-only Supabase Storage configuration (never expose secret key to frontend)
  SUPABASE_URL: z.string().url("SUPABASE_URL must be a valid URL"),
  SUPABASE_SECRET_KEY: z.string().min(1, "SUPABASE_SECRET_KEY is required"),
  SUPABASE_BUCKET: z.string().min(1).default("ciphernest-private"),
  SUPABASE_PUBLISHABLE_KEY: optionalNonEmptyString(1),
  SUPABASE_JWKS_URL: z.preprocess(
    (val) => (typeof val === "string" && val.trim() === "" ? undefined : val),
    z.string().url().optional()
  ),

  MAX_UPLOAD_SIZE_BYTES: z.coerce
    .number()
    .int()
    .min(1024)
    .max(50 * 1024 * 1024)
    .default(10 * 1024 * 1024),

  AUDIT_ANCHOR_HMAC_SECRET: optionalNonEmptyString(32),
});

export type AppEnv = z.infer<typeof envSchema>;

export function parseEnv(rawEnv: NodeJS.ProcessEnv): AppEnv {
  const parsed = envSchema.safeParse(rawEnv);
  if (!parsed.success) {
    const formatted = parsed.error.issues
      .map((issue) => `${issue.path.join(".")}: ${issue.message}`)
      .join("; ");
    throw new Error(`Invalid environment configuration: ${formatted}`);
  }

  if (parsed.data.NODE_ENV === "production" && !parsed.data.COOKIE_SECURE) {
    throw new Error(
      "Invalid environment configuration: COOKIE_SECURE must be true in production"
    );
  }

  if (parsed.data.COOKIE_SAME_SITE === "none" && !parsed.data.COOKIE_SECURE) {
    throw new Error(
      "Invalid environment configuration: COOKIE_SECURE must be true when COOKIE_SAME_SITE=none"
    );
  }

  return parsed.data;
}

let cachedEnv: AppEnv | null = null;

export function getEnv(): AppEnv {
  if (!cachedEnv) {
    cachedEnv = parseEnv(process.env);
  }
  return cachedEnv;
}

export function resetEnvCacheForTests(): void {
  cachedEnv = null;
}
