import { SharePermission } from "@prisma/client";
import { z } from "zod";

const ISO_DATETIME_WITH_TZ_REGEX =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,6}))?)?(Z|[+-]\d{2}:\d{2})$/;

export function isValidIsoUtcOrOffsetDatetime(value: string): boolean {
  const match = ISO_DATETIME_WITH_TZ_REGEX.exec(value);
  if (!match) return false;

  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = match[6] ? Number(match[6]) : 0;

  if (month < 1 || month > 12 || day < 1 || day > 31) return false;
  if (hour > 23 || minute > 59 || second > 59) return false;

  // Verify calendar validity (rejects e.g. 2026-02-30)
  const checkUtc = new Date(Date.UTC(year, month - 1, day, 0, 0, 0));
  if (
    checkUtc.getUTCFullYear() !== year ||
    checkUtc.getUTCMonth() !== month - 1 ||
    checkUtc.getUTCDate() !== day
  ) {
    return false;
  }

  const parsed = new Date(value);
  return !Number.isNaN(parsed.getTime());
}

export const expiresAtInputSchema = z
  .string()
  .trim()
  .refine(isValidIsoUtcOrOffsetDatetime, {
    message:
      "Invalid expiration timestamp; must be a valid ISO-8601 datetime with timezone (e.g. Z or +00:00)",
  })
  .nullable()
  .optional();

export const createShareSchema = z
  .object({
    recipientEmail: z
      .string()
      .trim()
      .email("Valid recipient email is required")
      .max(254)
      .transform((val) => val.toLowerCase())
      .optional(),
    recipientId: z.string().uuid("Invalid recipient ID").optional(),
    permission: z.enum([SharePermission.VIEW, SharePermission.DOWNLOAD]),
    expiresAt: expiresAtInputSchema,
  })
  .strict()
  .refine(
    (data) =>
      (data.recipientEmail !== undefined && data.recipientId === undefined) ||
      (data.recipientEmail === undefined && data.recipientId !== undefined),
    {
      message: "Provide either recipientEmail or recipientId",
    }
  );

export const updateSharePermissionSchema = z
  .object({
    permission: z.enum([SharePermission.VIEW, SharePermission.DOWNLOAD]).optional(),
    expiresAt: expiresAtInputSchema,
  })
  .strict()
  .refine(
    (data) => data.permission !== undefined || data.expiresAt !== undefined,
    {
      message: "Provide permission and/or expiresAt to update",
    }
  );

export const sharedQuerySchema = z.object({
  search: z.string().trim().max(120).optional(),
  permission: z.enum([SharePermission.VIEW, SharePermission.DOWNLOAD]).optional(),
  status: z.enum(["ACTIVE", "EXPIRED", "REVOKED"]).optional(),
  sortBy: z.enum(["createdAt", "originalFilename"]).default("createdAt"),
  sortOrder: z.enum(["asc", "desc"]).default("desc"),
  page: z.coerce.number().int().min(1).default(1),
  pageSize: z.coerce.number().int().min(1).max(50).default(10),
});
