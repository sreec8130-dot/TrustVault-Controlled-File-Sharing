import { AuditAction } from "@prisma/client";
import { z } from "zod";

export const auditQuerySchema = z.object({
  action: z
    .enum([
      AuditAction.LOGIN,
      AuditAction.UPLOAD,
      AuditAction.SHARE,
      AuditAction.REVOKE,
      AuditAction.VIEW,
      AuditAction.DOWNLOAD,
      AuditAction.DELETE,
      AuditAction.SHARE_EXPIRATION_SET,
      AuditAction.SHARE_EXPIRATION_UPDATED,
      AuditAction.ACCESS_DENIED_EXPIRED,
      AuditAction.INTEGRITY_CHECK_FAILED,
    ])
    .optional(),
  documentId: z.string().uuid("Invalid document ID").optional(),
  fromDate: z.coerce.date().optional(),
  toDate: z.coerce.date().optional(),
  page: z.coerce.number().int().min(1).default(1),
  pageSize: z.coerce.number().int().min(1).max(100).default(20),
});
