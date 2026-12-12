import { AuditAction, Prisma, SharePermission } from "@prisma/client";
import { getPrisma } from "../db/prisma.js";
import { nowUtc } from "../utils/clock.js";
import { appendAuditLog } from "./auditService.js";
import { AppError } from "./authService.js";
import { authorizeDocumentAccess } from "./authorizationService.js";
import type { AuthenticatedUser } from "./sessionService.js";

export type ShareStatus = "ACTIVE" | "EXPIRED" | "REVOKED";

export interface ShareRecordDto {
  id: string;
  documentId: string;
  ownerId: string;
  recipientId: string;
  recipientName: string;
  recipientEmail: string;
  permission: SharePermission;
  isActive: boolean;
  status: ShareStatus;
  expiresAt: Date | null;
  revokedAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

export function computeShareStatus(
  share: { isActive: boolean; revokedAt: Date | null; expiresAt: Date | null },
  now: Date = nowUtc()
): ShareStatus {
  if (!share.isActive || share.revokedAt !== null) {
    return "REVOKED";
  }
  if (share.expiresAt !== null && share.expiresAt.getTime() <= now.getTime()) {
    return "EXPIRED";
  }
  return "ACTIVE";
}

function parseFutureExpiration(
  raw: string | null | undefined,
  now: Date
): Date | null | undefined {
  if (raw === undefined) return undefined;
  if (raw === null) return null;

  const parsed = new Date(raw);
  if (Number.isNaN(parsed.getTime())) {
    throw new AppError(
      400,
      "Invalid expiration date and time",
      "INVALID_EXPIRATION"
    );
  }
  if (parsed.getTime() <= now.getTime()) {
    throw new AppError(
      400,
      "Expiration date and time must be in the future",
      "INVALID_EXPIRATION"
    );
  }
  return parsed;
}

export async function createDocumentShare(params: {
  actingUser: AuthenticatedUser;
  documentId: string;
  recipientEmail?: string;
  recipientId?: string;
  permission: SharePermission;
  expiresAt?: string | null;
  ipAddress?: string | null;
}): Promise<ShareRecordDto> {
  const ctx = await authorizeDocumentAccess({
    user: params.actingUser,
    documentId: params.documentId,
    operation: "MANAGE_SHARES",
    ipAddress: params.ipAddress,
  });

  const currentTime = nowUtc();
  const parsedExpiresAt = parseFutureExpiration(params.expiresAt, currentTime) ?? null;

  const prisma = getPrisma();

  const recipient = await prisma.user.findFirst({
    where: params.recipientId
      ? { id: params.recipientId, isActive: true }
      : { email: params.recipientEmail, isActive: true },
    select: {
      id: true,
      name: true,
      email: true,
    },
  });

  if (!recipient) {
    throw new AppError(404, "Recipient user not found", "RECIPIENT_NOT_FOUND");
  }

  if (recipient.id === ctx.document.ownerId) {
    throw new AppError(
      400,
      "Cannot share a document with its own owner",
      "SELF_SHARE_FORBIDDEN"
    );
  }

  try {
    const share = await prisma.$transaction(async (tx) => {
      const existingActive = await tx.share.findFirst({
        where: {
          documentId: ctx.document.id,
          recipientId: recipient.id,
          isActive: true,
          revokedAt: null,
        },
        select: { id: true },
      });

      if (existingActive) {
        throw new AppError(
          409,
          "An active share already exists for this recipient. Update or revoke it instead.",
          "DUPLICATE_ACTIVE_SHARE"
        );
      }

      const createdShare = await tx.share.create({
        data: {
          documentId: ctx.document.id,
          ownerId: ctx.document.ownerId,
          recipientId: recipient.id,
          permission: params.permission,
          isActive: true,
          expiresAt: parsedExpiresAt,
          revokedAt: null,
        },
        select: {
          id: true,
          documentId: true,
          ownerId: true,
          recipientId: true,
          permission: true,
          isActive: true,
          expiresAt: true,
          revokedAt: true,
          createdAt: true,
          updatedAt: true,
        },
      });

      await appendAuditLog(tx, {
        actorId: params.actingUser.id,
        action: AuditAction.SHARE,
        documentId: ctx.document.id,
        ipAddress: params.ipAddress ?? null,
        metadata: {
          shareId: createdShare.id,
          recipientId: recipient.id,
          recipientEmail: recipient.email,
          permission: params.permission,
          expiresAt: parsedExpiresAt ? parsedExpiresAt.toISOString() : null,
        },
      });

      if (parsedExpiresAt !== null) {
        await appendAuditLog(tx, {
          actorId: params.actingUser.id,
          action: AuditAction.SHARE_EXPIRATION_SET,
          documentId: ctx.document.id,
          ipAddress: params.ipAddress ?? null,
          metadata: {
            shareId: createdShare.id,
            recipientId: recipient.id,
            recipientEmail: recipient.email,
            permission: params.permission,
            expiresAt: parsedExpiresAt.toISOString(),
          },
        });
      }

      return createdShare;
    });

    return {
      ...share,
      status: computeShareStatus(share, currentTime),
      recipientName: recipient.name,
      recipientEmail: recipient.email,
    };
  } catch (err) {
    if (
      err instanceof Prisma.PrismaClientKnownRequestError &&
      err.code === "P2002"
    ) {
      throw new AppError(
        409,
        "An active share already exists for this recipient",
        "DUPLICATE_ACTIVE_SHARE"
      );
    }
    throw err;
  }
}

export async function listDocumentShares(params: {
  actingUser: AuthenticatedUser;
  documentId: string;
}): Promise<ShareRecordDto[]> {
  const ctx = await authorizeDocumentAccess({
    user: params.actingUser,
    documentId: params.documentId,
    operation: "MANAGE_SHARES",
  });

  const currentTime = nowUtc();
  const prisma = getPrisma();
  const shares = await prisma.share.findMany({
    where: { documentId: ctx.document.id },
    orderBy: [{ isActive: "desc" }, { createdAt: "desc" }],
    select: {
      id: true,
      documentId: true,
      ownerId: true,
      recipientId: true,
      permission: true,
      isActive: true,
      expiresAt: true,
      revokedAt: true,
      createdAt: true,
      updatedAt: true,
      recipient: {
        select: {
          name: true,
          email: true,
        },
      },
    },
  });

  return shares.map((s) => ({
    id: s.id,
    documentId: s.documentId,
    ownerId: s.ownerId,
    recipientId: s.recipientId,
    recipientName: s.recipient.name,
    recipientEmail: s.recipient.email,
    permission: s.permission,
    isActive: s.isActive,
    status: computeShareStatus(s, currentTime),
    expiresAt: s.expiresAt,
    revokedAt: s.revokedAt,
    createdAt: s.createdAt,
    updatedAt: s.updatedAt,
  }));
}

export async function updateSharePermission(params: {
  actingUser: AuthenticatedUser;
  documentId: string;
  shareId: string;
  permission?: SharePermission;
  expiresAt?: string | null;
  ipAddress?: string | null;
}): Promise<ShareRecordDto> {
  const ctx = await authorizeDocumentAccess({
    user: params.actingUser,
    documentId: params.documentId,
    operation: "MANAGE_SHARES",
    ipAddress: params.ipAddress,
  });

  const currentTime = nowUtc();
  const parsedExpiresAt = parseFutureExpiration(params.expiresAt, currentTime);

  const prisma = getPrisma();
  const updated = await prisma.$transaction(async (tx) => {
    const existing = await tx.share.findFirst({
      where: {
        id: params.shareId,
        documentId: ctx.document.id,
      },
      select: {
        id: true,
        recipientId: true,
        permission: true,
        isActive: true,
        expiresAt: true,
        revokedAt: true,
      },
    });

    if (!existing) {
      throw new AppError(404, "Share record not found", "SHARE_NOT_FOUND");
    }

    if (!existing.isActive || existing.revokedAt !== null) {
      throw new AppError(
        400,
        "Cannot modify a revoked share. Create a new share instead.",
        "SHARE_REVOKED"
      );
    }

    const updateData: { permission?: SharePermission; expiresAt?: Date | null } = {};
    if (params.permission !== undefined) {
      updateData.permission = params.permission;
    }
    if (parsedExpiresAt !== undefined) {
      updateData.expiresAt = parsedExpiresAt;
    }

    const saved = await tx.share.update({
      where: { id: existing.id },
      data: updateData,
      select: {
        id: true,
        documentId: true,
        ownerId: true,
        recipientId: true,
        permission: true,
        isActive: true,
        expiresAt: true,
        revokedAt: true,
        createdAt: true,
        updatedAt: true,
        recipient: {
          select: {
            name: true,
            email: true,
          },
        },
      },
    });

    const permissionChanged =
      params.permission !== undefined && params.permission !== existing.permission;

    if (permissionChanged) {
      await appendAuditLog(tx, {
        actorId: params.actingUser.id,
        action: AuditAction.SHARE,
        documentId: ctx.document.id,
        ipAddress: params.ipAddress ?? null,
        metadata: {
          shareId: saved.id,
          recipientId: saved.recipientId,
          previousPermission: existing.permission,
          permission: saved.permission,
          permissionUpdated: true,
        },
      });
    }

    if (parsedExpiresAt !== undefined) {
      const prevIso = existing.expiresAt ? existing.expiresAt.toISOString() : null;
      const nextIso = parsedExpiresAt ? parsedExpiresAt.toISOString() : null;

      await appendAuditLog(tx, {
        actorId: params.actingUser.id,
        action: AuditAction.SHARE_EXPIRATION_UPDATED,
        documentId: ctx.document.id,
        ipAddress: params.ipAddress ?? null,
        metadata: {
          shareId: saved.id,
          recipientId: saved.recipientId,
          previousExpiresAt: prevIso,
          expiresAt: nextIso,
          permission: saved.permission,
        },
      });
    }

    return saved;
  });

  return {
    id: updated.id,
    documentId: updated.documentId,
    ownerId: updated.ownerId,
    recipientId: updated.recipientId,
    recipientName: updated.recipient.name,
    recipientEmail: updated.recipient.email,
    permission: updated.permission,
    isActive: updated.isActive,
    status: computeShareStatus(updated, currentTime),
    expiresAt: updated.expiresAt,
    revokedAt: updated.revokedAt,
    createdAt: updated.createdAt,
    updatedAt: updated.updatedAt,
  };
}

export async function revokeDocumentShare(params: {
  actingUser: AuthenticatedUser;
  documentId: string;
  shareId: string;
  ipAddress?: string | null;
}): Promise<{ id: string; documentId: string; revokedAt: Date }> {
  const ctx = await authorizeDocumentAccess({
    user: params.actingUser,
    documentId: params.documentId,
    operation: "MANAGE_SHARES",
    ipAddress: params.ipAddress,
  });

  const prisma = getPrisma();
  const now = nowUtc();

  const revoked = await prisma.$transaction(async (tx) => {
    const existing = await tx.share.findFirst({
      where: {
        id: params.shareId,
        documentId: ctx.document.id,
      },
      select: {
        id: true,
        recipientId: true,
        isActive: true,
        revokedAt: true,
      },
    });

    if (!existing) {
      throw new AppError(404, "Share record not found", "SHARE_NOT_FOUND");
    }

    if (!existing.isActive || existing.revokedAt !== null) {
      throw new AppError(400, "Share access is already revoked", "ALREADY_REVOKED");
    }

    const updated = await tx.share.update({
      where: { id: existing.id },
      data: {
        isActive: false,
        revokedAt: now,
      },
      select: {
        id: true,
        documentId: true,
        revokedAt: true,
      },
    });

    await appendAuditLog(tx, {
      actorId: params.actingUser.id,
      action: AuditAction.REVOKE,
      documentId: ctx.document.id,
      ipAddress: params.ipAddress ?? null,
      metadata: {
        shareId: updated.id,
        recipientId: existing.recipientId,
      },
    });

    return updated;
  });

  return {
    id: revoked.id,
    documentId: revoked.documentId,
    revokedAt: revoked.revokedAt!,
  };
}

export interface SharedWithMeQuery {
  recipientId: string;
  search?: string;
  permission?: SharePermission;
  status?: ShareStatus;
  sortBy: "createdAt" | "originalFilename";
  sortOrder: "asc" | "desc";
  page: number;
  pageSize: number;
}

export async function listSharedWithMeDocuments(query: SharedWithMeQuery) {
  const prisma = getPrisma();
  const currentTime = nowUtc();

  const documentFilter: Prisma.DocumentWhereInput = {
    deletedAt: null,
  };
  if (query.search) {
    documentFilter.originalFilename = {
      contains: query.search,
      mode: "insensitive",
    };
  }

  const where: Prisma.ShareWhereInput = {
    recipientId: query.recipientId,
    document: documentFilter,
  };

  if (query.permission) {
    where.permission = query.permission;
  }

  if (query.status === "ACTIVE") {
    where.isActive = true;
    where.revokedAt = null;
    where.OR = [{ expiresAt: null }, { expiresAt: { gt: currentTime } }];
  } else if (query.status === "EXPIRED") {
    where.isActive = true;
    where.revokedAt = null;
    where.expiresAt = { lte: currentTime };
  } else if (query.status === "REVOKED") {
    where.OR = [{ isActive: false }, { revokedAt: { not: null } }];
  }

  const orderBy: Prisma.ShareOrderByWithRelationInput =
    query.sortBy === "originalFilename"
      ? { document: { originalFilename: query.sortOrder } }
      : { createdAt: query.sortOrder };

  const [total, shares] = await Promise.all([
    prisma.share.count({ where }),
    prisma.share.findMany({
      where,
      orderBy,
      skip: (query.page - 1) * query.pageSize,
      take: query.pageSize,
      select: {
        id: true,
        permission: true,
        isActive: true,
        expiresAt: true,
        revokedAt: true,
        createdAt: true,
        owner: {
          select: {
            id: true,
            name: true,
          },
        },
        document: {
          select: {
            id: true,
            originalFilename: true,
            mimeType: true,
            sizeBytes: true,
            createdAt: true,
          },
        },
      },
    }),
  ]);

  return {
    items: shares.map((s) => {
      const status = computeShareStatus(s, currentTime);
      const isAccessible = status === "ACTIVE";
      return {
        shareId: s.id,
        documentId: s.document.id,
        originalFilename: s.document.originalFilename,
        mimeType: s.document.mimeType,
        sizeBytes: s.document.sizeBytes,
        ownerName: s.owner.name,
        permission: s.permission,
        status,
        expiresAt: s.expiresAt,
        revokedAt: s.revokedAt,
        canView: isAccessible,
        canDownload: isAccessible && s.permission === SharePermission.DOWNLOAD,
        sharedAt: s.createdAt,
        documentCreatedAt: s.document.createdAt,
      };
    }),
    pagination: {
      page: query.page,
      pageSize: query.pageSize,
      total,
      totalPages: Math.max(1, Math.ceil(total / query.pageSize)),
    },
  };
}
