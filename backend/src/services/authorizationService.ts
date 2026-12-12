import {
  AuditAction,
  Role,
  SharePermission,
  type Document,
  type Share,
} from "@prisma/client";
import { getPrisma } from "../db/prisma.js";
import { nowUtc } from "../utils/clock.js";
import { appendAuditLog } from "./auditService.js";
import { AppError } from "./authService.js";
import type { AuthenticatedUser } from "./sessionService.js";

export type DocumentOperation =
  | "READ_METADATA"
  | "VIEW_DOCUMENT"
  | "DOWNLOAD_DOCUMENT"
  | "MANAGE_SHARES"
  | "DELETE_DOCUMENT"
  | "READ_AUDIT";

export type EffectiveAccessLevel = "OWNER" | "ADMIN" | "DOWNLOAD" | "VIEW";

export interface DocumentAuthorizationContext {
  document: Pick<
    Document,
    | "id"
    | "ownerId"
    | "originalFilename"
    | "mimeType"
    | "sizeBytes"
    | "objectKey"
    | "sha256Checksum"
    | "deletedAt"
    | "createdAt"
    | "updatedAt"
  > & {
    owner: {
      id: string;
      name: string;
      email: string;
    };
  };
  activeShare: Pick<
    Share,
    "id" | "permission" | "isActive" | "expiresAt" | "revokedAt" | "createdAt"
  > | null;
  effectiveAccess: EffectiveAccessLevel;
}

export interface PolicyEvaluationResult {
  allowed: boolean;
  effectiveAccess?: EffectiveAccessLevel;
  expired?: boolean;
  reason?: string;
}

/**
 * Pure policy evaluator (unit-testable without a database).
 * Implements deny-by-default authorization across every document operation.
 */
export function evaluateDocumentPolicy(params: {
  user: Pick<AuthenticatedUser, "id" | "role" | "isActive">;
  document: { ownerId: string; deletedAt: Date | null };
  activeShare: {
    permission: SharePermission;
    isActive: boolean;
    expiresAt?: Date | null;
    revokedAt: Date | null;
  } | null;
  operation: DocumentOperation;
  now?: Date;
}): PolicyEvaluationResult {
  if (!params.user.isActive) {
    return { allowed: false, reason: "Account is inactive" };
  }

  const isOwner = params.document.ownerId === params.user.id;
  const isAdmin = params.user.role === Role.ADMIN;

  if (params.document.deletedAt !== null) {
    // Preserve owner and admin audit visibility after document soft-deletion.
    if (params.operation === "READ_AUDIT" && (isOwner || isAdmin)) {
      return {
        allowed: true,
        effectiveAccess: isOwner ? "OWNER" : "ADMIN",
      };
    }
    return { allowed: false, reason: "Document is deleted" };
  }

  if (isOwner) {
    return { allowed: true, effectiveAccess: "OWNER" };
  }

  // Least-privilege admin policy:
  // Admins may govern sharing, perform administrative deletion, and inspect document audits,
  // but cannot silently view/download confidential file contents unless explicitly shared.
  if (isAdmin) {
    if (
      params.operation === "MANAGE_SHARES" ||
      params.operation === "DELETE_DOCUMENT" ||
      params.operation === "READ_AUDIT"
    ) {
      return { allowed: true, effectiveAccess: "ADMIN" };
    }
  }

  const evaluationTime = params.now ?? nowUtc();

  const isNotRevoked =
    params.activeShare !== null &&
    params.activeShare.isActive === true &&
    params.activeShare.revokedAt === null;

  if (isNotRevoked && params.activeShare) {
    const expiresAt = params.activeShare.expiresAt ?? null;
    if (expiresAt !== null && expiresAt.getTime() <= evaluationTime.getTime()) {
      return {
        allowed: false,
        expired: true,
        reason: "Share access has expired",
      };
    }

    const perm = params.activeShare.permission;
    if (params.operation === "READ_METADATA" || params.operation === "VIEW_DOCUMENT") {
      return {
        allowed: true,
        effectiveAccess: perm === SharePermission.DOWNLOAD ? "DOWNLOAD" : "VIEW",
      };
    }

    if (params.operation === "DOWNLOAD_DOCUMENT") {
      if (perm === SharePermission.DOWNLOAD) {
        return { allowed: true, effectiveAccess: "DOWNLOAD" };
      }
      return {
        allowed: false,
        reason: "VIEW permission does not allow downloading",
      };
    }

    // Recipients (VIEW or DOWNLOAD) can NEVER share, revoke, delete, or read owner audit history.
    return {
      allowed: false,
      reason: "Recipients cannot perform owner management or audit operations",
    };
  }

  return { allowed: false, reason: "No authorization for requested operation" };
}

/**
 * Authorizes a document operation directly against the current PostgreSQL state.
 * Never trusts cached permissions or client-supplied ownership/permission claims.
 * Evaluates share expiration strictly against server UTC time.
 */
export async function authorizeDocumentAccess(params: {
  user: AuthenticatedUser;
  documentId: string;
  operation: DocumentOperation;
  ipAddress?: string | null;
}): Promise<DocumentAuthorizationContext> {
  const prisma = getPrisma();
  const currentTime = nowUtc();

  const doc = await prisma.document.findUnique({
    where: { id: params.documentId },
    select: {
      id: true,
      ownerId: true,
      originalFilename: true,
      mimeType: true,
      sizeBytes: true,
      objectKey: true,
      sha256Checksum: true,
      deletedAt: true,
      createdAt: true,
      updatedAt: true,
      owner: {
        select: {
          id: true,
          name: true,
          email: true,
        },
      },
    },
  });

  if (!doc) {
    throw new AppError(404, "Document not found", "DOCUMENT_NOT_FOUND");
  }

  if (doc.deletedAt !== null && params.operation !== "READ_AUDIT") {
    // Do not leak whether a deleted document existed or its metadata on normal access.
    throw new AppError(404, "Document not found", "DOCUMENT_NOT_FOUND");
  }

  const activeShare =
    doc.ownerId === params.user.id
      ? null
      : await prisma.share.findFirst({
          where: {
            documentId: doc.id,
            recipientId: params.user.id,
            isActive: true,
            revokedAt: null,
          },
          select: {
            id: true,
            permission: true,
            isActive: true,
            expiresAt: true,
            revokedAt: true,
            createdAt: true,
          },
        });

  const decision = evaluateDocumentPolicy({
    user: params.user,
    document: doc,
    activeShare,
    operation: params.operation,
    now: currentTime,
  });

  if (!decision.allowed || !decision.effectiveAccess) {
    if (decision.expired && activeShare) {
      await prisma.$transaction(async (tx) => {
        await appendAuditLog(tx, {
          actorId: params.user.id,
          action: AuditAction.ACCESS_DENIED_EXPIRED,
          documentId: doc.id,
          ipAddress: params.ipAddress ?? null,
          metadata: {
            shareId: activeShare.id,
            expiresAt: activeShare.expiresAt?.toISOString() ?? null,
            deniedAt: currentTime.toISOString(),
            operation: params.operation,
          },
        });
      });

      throw new AppError(403, "Share access has expired", "SHARE_EXPIRED");
    }

    throw new AppError(403, "Access denied", "FORBIDDEN");
  }

  return {
    document: doc,
    activeShare,
    effectiveAccess: decision.effectiveAccess,
  };
}
