import { AuditAction, Prisma } from "@prisma/client";
import { Readable } from "node:stream";
import { getEnv } from "../config/env.js";
import { getPrisma } from "../db/prisma.js";
import { nowUtc } from "../utils/clock.js";
import { sha256Hex, timingSafeEqualHex } from "../utils/crypto.js";
import { validateUploadedFile } from "../validation/fileValidation.js";
import { appendAuditLog } from "./auditService.js";
import { AppError } from "./authService.js";
import {
  authorizeDocumentAccess,
  type EffectiveAccessLevel,
} from "./authorizationService.js";
import type { AuthenticatedUser } from "./sessionService.js";
import {
  deletePrivateObject,
  generatePrivateObjectKey,
  getPrivateObjectBuffer,
  putPrivateObject,
} from "./storageService.js";

export interface PublicDocumentMetadata {
  id: string;
  ownerId: string;
  originalFilename: string;
  mimeType: string;
  sizeBytes: number;
  sha256Checksum: string;
  createdAt: Date;
  updatedAt: Date;
  activeShareCount?: number;
}

export async function uploadDocument(params: {
  ownerId: string;
  originalname: string;
  mimetype: string;
  buffer: Buffer;
  ipAddress?: string | null;
}): Promise<PublicDocumentMetadata> {
  const env = getEnv();
  const prisma = getPrisma();

  const validated = await validateUploadedFile({
    originalname: params.originalname,
    mimetype: params.mimetype,
    buffer: params.buffer,
    maxSizeBytes: env.MAX_UPLOAD_SIZE_BYTES,
  });

  const objectKey = generatePrivateObjectKey();

  await putPrivateObject({
    objectKey,
    body: validated.buffer,
    contentType: validated.mimeType,
    sha256Checksum: validated.sha256Checksum,
  });

  try {
    const doc = await prisma.$transaction(async (tx) => {
      const created = await tx.document.create({
        data: {
          ownerId: params.ownerId,
          originalFilename: validated.originalFilename,
          mimeType: validated.mimeType,
          sizeBytes: validated.sizeBytes,
          objectKey,
          sha256Checksum: validated.sha256Checksum,
        },
        select: {
          id: true,
          ownerId: true,
          originalFilename: true,
          mimeType: true,
          sizeBytes: true,
          sha256Checksum: true,
          createdAt: true,
          updatedAt: true,
        },
      });

      await appendAuditLog(tx, {
        actorId: params.ownerId,
        action: AuditAction.UPLOAD,
        documentId: created.id,
        ipAddress: params.ipAddress ?? null,
        metadata: {
          originalFilename: created.originalFilename,
          mimeType: created.mimeType,
          sizeBytes: created.sizeBytes,
        },
      });

      return created;
    });

    return doc;
  } catch (err) {
    // Compensating cleanup so failed DB persistence never leaves orphaned private S3 objects.
    try {
      await deletePrivateObject(objectKey);
    } catch {
      // Best-effort cleanup; original error is rethrown
    }
    throw err;
  }
}

export interface OwnedDocumentsQuery {
  ownerId: string;
  search?: string;
  mimeType?: string;
  sortBy: "createdAt" | "originalFilename" | "sizeBytes";
  sortOrder: "asc" | "desc";
  page: number;
  pageSize: number;
}

export async function listOwnedDocuments(query: OwnedDocumentsQuery) {
  const prisma = getPrisma();

  const where: Prisma.DocumentWhereInput = {
    ownerId: query.ownerId,
    deletedAt: null,
  };

  if (query.search) {
    where.originalFilename = {
      contains: query.search,
      mode: "insensitive",
    };
  }

  if (query.mimeType) {
    where.mimeType = query.mimeType;
  }

  const orderBy: Prisma.DocumentOrderByWithRelationInput = {
    [query.sortBy]: query.sortOrder,
  };

  const [total, docs] = await Promise.all([
    prisma.document.count({ where }),
    prisma.document.findMany({
      where,
      orderBy,
      skip: (query.page - 1) * query.pageSize,
      take: query.pageSize,
      select: {
        id: true,
        ownerId: true,
        originalFilename: true,
        mimeType: true,
        sizeBytes: true,
        sha256Checksum: true,
        createdAt: true,
        updatedAt: true,
        _count: {
          select: {
            shares: {
              where: {
                isActive: true,
                revokedAt: null,
                OR: [{ expiresAt: null }, { expiresAt: { gt: nowUtc() } }],
              },
            },
          },
        },
      },
    }),
  ]);

  return {
    items: docs.map((d) => ({
      id: d.id,
      ownerId: d.ownerId,
      originalFilename: d.originalFilename,
      mimeType: d.mimeType,
      sizeBytes: d.sizeBytes,
      sha256Checksum: d.sha256Checksum,
      createdAt: d.createdAt,
      updatedAt: d.updatedAt,
      activeShareCount: d._count.shares,
    })),
    pagination: {
      page: query.page,
      pageSize: query.pageSize,
      total,
      totalPages: Math.max(1, Math.ceil(total / query.pageSize)),
    },
  };
}

export function assertValidDocumentFilePresent(
  file: Express.Multer.File | undefined
): asserts file is Express.Multer.File {
  if (!file) {
    throw new AppError(400, "No document file provided in 'file' field", "FILE_REQUIRED");
  }
}

export type DocumentIntegrityStatus = "VERIFIED" | "INTEGRITY_CHECK_FAILED";

export function verifyBufferSha256(
  buffer: Buffer,
  expectedSha256: string
): { verified: boolean; actualSha256: string } {
  const actualSha256 = sha256Hex(buffer);
  const verified = timingSafeEqualHex(
    actualSha256.toLowerCase(),
    expectedSha256.toLowerCase()
  );
  return { verified, actualSha256 };
}

export async function getAuthorizedDocumentMetadata(params: {
  user: AuthenticatedUser;
  documentId: string;
  ipAddress?: string | null;
}) {
  const ctx = await authorizeDocumentAccess({
    user: params.user,
    documentId: params.documentId,
    operation: "READ_METADATA",
    ipAddress: params.ipAddress,
  });

  let integrityStatus: DocumentIntegrityStatus = "INTEGRITY_CHECK_FAILED";
  let actualSha256: string | null = null;

  try {
    const buffer = await getPrivateObjectBuffer(ctx.document.objectKey);
    const check = verifyBufferSha256(buffer, ctx.document.sha256Checksum);
    actualSha256 = check.actualSha256;
    integrityStatus = check.verified ? "VERIFIED" : "INTEGRITY_CHECK_FAILED";
  } catch {
    integrityStatus = "INTEGRITY_CHECK_FAILED";
  }

  if (integrityStatus === "INTEGRITY_CHECK_FAILED") {
    const prisma = getPrisma();
    await prisma.$transaction(async (tx) => {
      await appendAuditLog(tx, {
        actorId: params.user.id,
        action: AuditAction.INTEGRITY_CHECK_FAILED,
        documentId: ctx.document.id,
        ipAddress: params.ipAddress ?? null,
        metadata: {
          expectedSha256: ctx.document.sha256Checksum,
          actualSha256,
          operation: "READ_METADATA",
        },
      });
    });
  }

  return {
    id: ctx.document.id,
    ownerId: ctx.document.ownerId,
    ownerName: ctx.document.owner.name,
    originalFilename: ctx.document.originalFilename,
    mimeType: ctx.document.mimeType,
    sizeBytes: ctx.document.sizeBytes,
    sha256Checksum: ctx.document.sha256Checksum,
    integrityStatus,
    createdAt: ctx.document.createdAt,
    updatedAt: ctx.document.updatedAt,
    effectiveAccess: ctx.effectiveAccess as EffectiveAccessLevel,
    canDownload:
      integrityStatus === "VERIFIED" &&
      (ctx.effectiveAccess === "OWNER" || ctx.effectiveAccess === "DOWNLOAD"),
    canManage: ctx.effectiveAccess === "OWNER",
  };
}

export async function openAuthorizedDocumentStream(params: {
  user: AuthenticatedUser;
  documentId: string;
  mode: "view" | "download";
  ipAddress?: string | null;
}): Promise<{
  stream: Readable;
  originalFilename: string;
  mimeType: string;
  sizeBytes: number;
}> {
  const ctx = await authorizeDocumentAccess({
    user: params.user,
    documentId: params.documentId,
    operation: params.mode === "download" ? "DOWNLOAD_DOCUMENT" : "VIEW_DOCUMENT",
    ipAddress: params.ipAddress,
  });

  const buffer = await getPrivateObjectBuffer(ctx.document.objectKey);
  const { verified, actualSha256 } = verifyBufferSha256(
    buffer,
    ctx.document.sha256Checksum
  );

  const prisma = getPrisma();

  if (!verified) {
    await prisma.$transaction(async (tx) => {
      await appendAuditLog(tx, {
        actorId: params.user.id,
        action: AuditAction.INTEGRITY_CHECK_FAILED,
        documentId: ctx.document.id,
        ipAddress: params.ipAddress ?? null,
        metadata: {
          expectedSha256: ctx.document.sha256Checksum,
          actualSha256,
          mode: params.mode,
        },
      });
    });

    throw new AppError(
      409,
      "Integrity Check Failed: stored file checksum does not match expected SHA-256 hash",
      "INTEGRITY_CHECK_FAILED"
    );
  }

  await prisma.$transaction(async (tx) => {
    await appendAuditLog(tx, {
      actorId: params.user.id,
      action:
        params.mode === "download" ? AuditAction.DOWNLOAD : AuditAction.VIEW,
      documentId: ctx.document.id,
      ipAddress: params.ipAddress ?? null,
      metadata: {
        effectiveAccess: ctx.effectiveAccess,
        originalFilename: ctx.document.originalFilename,
        sha256Verified: true,
      },
    });
  });

  return {
    stream: Readable.from(buffer),
    originalFilename: ctx.document.originalFilename,
    mimeType: ctx.document.mimeType,
    sizeBytes: ctx.document.sizeBytes,
  };
}

export async function softDeleteDocument(params: {
  user: AuthenticatedUser;
  documentId: string;
  ipAddress?: string | null;
}): Promise<{ id: string; deletedAt: Date }> {
  const ctx = await authorizeDocumentAccess({
    user: params.user,
    documentId: params.documentId,
    operation: "DELETE_DOCUMENT",
  });

  const prisma = getPrisma();
  const now = new Date();

  const updated = await prisma.$transaction(async (tx) => {
    await tx.share.updateMany({
      where: {
        documentId: ctx.document.id,
        isActive: true,
        revokedAt: null,
      },
      data: {
        isActive: false,
        revokedAt: now,
      },
    });

    const deletedDoc = await tx.document.update({
      where: { id: ctx.document.id },
      data: { deletedAt: now },
      select: { id: true, deletedAt: true },
    });

    await appendAuditLog(tx, {
      actorId: params.user.id,
      action: AuditAction.DELETE,
      documentId: ctx.document.id,
      ipAddress: params.ipAddress ?? null,
      metadata: {
        originalFilename: ctx.document.originalFilename,
      },
    });

    return deletedDoc;
  });

  // Purge confidential bytes from private object storage after DB soft-delete commits.
  try {
    await deletePrivateObject(ctx.document.objectKey);
  } catch {
    // Document remains permanently inaccessible due to deletedAt !== null.
  }

  return { id: updated.id, deletedAt: updated.deletedAt! };
}
