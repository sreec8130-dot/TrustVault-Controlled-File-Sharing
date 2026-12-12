import crypto from "node:crypto";
import { AuditAction, Prisma, type AuditLog } from "@prisma/client";
import { getEnv } from "../config/env.js";
import { getPrisma } from "../db/prisma.js";
import { nowUtc } from "../utils/clock.js";
import { sha256Hex } from "../utils/crypto.js";

export const GENESIS_AUDIT_HASH = "0".repeat(64);
const AUDIT_ADVISORY_LOCK_KEY = "ciphernest_audit_chain_lock_v1";

export type PrismaTx = Prisma.TransactionClient;

export interface AuditInput {
  actorId: string;
  action: AuditAction;
  documentId?: string | null;
  metadata?: Record<string, unknown> | null;
  ipAddress?: string | null;
}

export interface CanonicalAuditPayloadInput {
  id: string;
  sequence: bigint;
  actorId: string;
  action: AuditAction;
  documentId: string | null;
  metadata: unknown;
  ipAddress: string | null;
  createdAt: Date;
}

/**
 * Recursively sorts object keys so JSON serialization is 100% deterministic
 * across Node/PostgreSQL JSONB round-trips.
 */
export function canonicalizeValue(value: unknown): unknown {
  if (value === null || value === undefined) {
    return null;
  }
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeValue(item));
  }
  if (value instanceof Date) {
    return value.toISOString();
  }
  if (typeof value === "bigint") {
    return value.toString();
  }
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort()) {
      const v = record[key];
      if (v !== undefined) {
        sorted[key] = canonicalizeValue(v);
      }
    }
    return sorted;
  }
  return value;
}

export function buildCanonicalAuditString(entry: CanonicalAuditPayloadInput): string {
  const normalized = canonicalizeValue({
    id: entry.id,
    sequence: entry.sequence.toString(),
    actorId: entry.actorId,
    action: entry.action,
    documentId: entry.documentId ?? null,
    metadata: entry.metadata ?? null,
    ipAddress: entry.ipAddress ?? null,
    createdAt: entry.createdAt.toISOString(),
  });
  return JSON.stringify(normalized);
}

export function computeAuditHash(
  previousHash: string,
  entry: CanonicalAuditPayloadInput
): string {
  const canonical = buildCanonicalAuditString(entry);
  return sha256Hex(`${previousHash}\n${canonical}`);
}

/**
 * Appends a single tamper-evident audit entry inside the caller's database transaction.
 * Acquires a PostgreSQL transaction-scoped advisory lock so concurrent operations
 * strictly serialize hash-chain reads and writes without broken chains.
 */
export async function appendAuditLog(
  tx: PrismaTx,
  input: AuditInput
): Promise<AuditLog> {
  await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${AUDIT_ADVISORY_LOCK_KEY}))`;

  const latest = await tx.auditLog.findFirst({
    orderBy: { sequence: "desc" },
    select: {
      sequence: true,
      currentHash: true,
    },
  });

  const nextSequence = latest ? latest.sequence + 1n : 1n;
  const previousHash = latest ? latest.currentHash : GENESIS_AUDIT_HASH;
  const id = crypto.randomUUID();
  const createdAt = nowUtc();
  const normalizedMetadata =
    input.metadata !== undefined && input.metadata !== null
      ? (canonicalizeValue(input.metadata) as Prisma.InputJsonValue)
      : Prisma.JsonNull;

  const currentHash = computeAuditHash(previousHash, {
    id,
    sequence: nextSequence,
    actorId: input.actorId,
    action: input.action,
    documentId: input.documentId ?? null,
    metadata: normalizedMetadata === Prisma.JsonNull ? null : normalizedMetadata,
    ipAddress: input.ipAddress ?? null,
    createdAt,
  });

  return tx.auditLog.create({
    data: {
      id,
      sequence: nextSequence,
      actorId: input.actorId,
      action: input.action,
      documentId: input.documentId ?? null,
      metadata: normalizedMetadata,
      ipAddress: input.ipAddress ?? null,
      previousHash,
      currentHash,
      createdAt,
    },
  });
}

export interface AuditChainIssue {
  sequence: string;
  auditId: string;
  type: "SEQUENCE_GAP" | "PREVIOUS_HASH_MISMATCH" | "HASH_MISMATCH";
  details: string;
}

export interface AuditVerificationReport {
  valid: boolean;
  totalRecords: number;
  latestSequence: string | null;
  latestHash: string | null;
  issues: AuditChainIssue[];
  checkpoint: {
    anchorMode: "hmac-signed" | "unsigned-local";
    signature: string | null;
    verifiedAt: string;
  };
}

/**
 * Pure chain verifier (unit-testable against synthetic or DB-fetched records).
 */
export function verifyAuditRecordList(
  records: ReadonlyArray<{
    id: string;
    sequence: bigint;
    actorId: string;
    action: AuditAction;
    documentId: string | null;
    metadata: unknown;
    ipAddress: string | null;
    previousHash: string;
    currentHash: string;
    createdAt: Date;
  }>
): {
  valid: boolean;
  totalRecords: number;
  latestSequence: string | null;
  latestHash: string | null;
  issues: AuditChainIssue[];
} {
  const issues: AuditChainIssue[] = [];
  let expectedSequence = 1n;
  let expectedPrevHash = GENESIS_AUDIT_HASH;

  for (const rec of records) {
    if (rec.sequence !== expectedSequence) {
      issues.push({
        sequence: rec.sequence.toString(),
        auditId: rec.id,
        type: "SEQUENCE_GAP",
        details: `Expected sequence ${expectedSequence.toString()}, found ${rec.sequence.toString()}`,
      });
    }

    if (rec.previousHash !== expectedPrevHash) {
      issues.push({
        sequence: rec.sequence.toString(),
        auditId: rec.id,
        type: "PREVIOUS_HASH_MISMATCH",
        details: "Previous hash link does not match preceding audit entry",
      });
    }

    const recomputed = computeAuditHash(rec.previousHash, {
      id: rec.id,
      sequence: rec.sequence,
      actorId: rec.actorId,
      action: rec.action,
      documentId: rec.documentId,
      metadata: rec.metadata,
      ipAddress: rec.ipAddress,
      createdAt: rec.createdAt,
    });

    if (recomputed !== rec.currentHash) {
      issues.push({
        sequence: rec.sequence.toString(),
        auditId: rec.id,
        type: "HASH_MISMATCH",
        details: "Stored currentHash does not match recomputed SHA-256 digest",
      });
    }

    expectedSequence = rec.sequence + 1n;
    expectedPrevHash = rec.currentHash;
  }

  const last = records.at(-1);
  return {
    valid: issues.length === 0,
    totalRecords: records.length,
    latestSequence: last ? last.sequence.toString() : null,
    latestHash: last ? last.currentHash : null,
    issues,
  };
}

export async function verifyFullAuditChain(): Promise<AuditVerificationReport> {
  const prisma = getPrisma();
  const env = getEnv();

  const records = await prisma.auditLog.findMany({
    orderBy: { sequence: "asc" },
    select: {
      id: true,
      sequence: true,
      actorId: true,
      action: true,
      documentId: true,
      metadata: true,
      ipAddress: true,
      previousHash: true,
      currentHash: true,
      createdAt: true,
    },
  });

  const result = verifyAuditRecordList(records);
  const verifiedAt = new Date().toISOString();

  let signature: string | null = null;
  let anchorMode: "hmac-signed" | "unsigned-local" = "unsigned-local";
  if (env.AUDIT_ANCHOR_HMAC_SECRET && result.latestHash) {
    anchorMode = "hmac-signed";
    signature = crypto
      .createHmac("sha256", env.AUDIT_ANCHOR_HMAC_SECRET)
      .update(`${result.latestSequence}:${result.latestHash}:${result.totalRecords}`)
      .digest("hex");
  }

  return {
    ...result,
    checkpoint: {
      anchorMode,
      signature,
      verifiedAt,
    },
  };
}

export interface AuditListQuery {
  documentId?: string;
  ownerIdScope?: string;
  action?: AuditAction;
  fromDate?: Date;
  toDate?: Date;
  page: number;
  pageSize: number;
}

export async function listAuditLogs(query: AuditListQuery) {
  const prisma = getPrisma();

  const where: Prisma.AuditLogWhereInput = {};

  if (query.documentId) {
    where.documentId = query.documentId;
  }
  if (query.ownerIdScope) {
    where.document = {
      ownerId: query.ownerIdScope,
    };
  }
  if (query.action) {
    where.action = query.action;
  }
  if (query.fromDate || query.toDate) {
    where.createdAt = {};
    if (query.fromDate) where.createdAt.gte = query.fromDate;
    if (query.toDate) where.createdAt.lte = query.toDate;
  }

  const [total, rows] = await Promise.all([
    prisma.auditLog.count({ where }),
    prisma.auditLog.findMany({
      where,
      orderBy: { sequence: "desc" },
      skip: (query.page - 1) * query.pageSize,
      take: query.pageSize,
      select: {
        id: true,
        sequence: true,
        actorId: true,
        action: true,
        documentId: true,
        metadata: true,
        ipAddress: true,
        previousHash: true,
        currentHash: true,
        createdAt: true,
        actor: {
          select: {
            id: true,
            name: true,
            email: true,
            role: true,
          },
        },
        document: {
          select: {
            id: true,
            originalFilename: true,
            deletedAt: true,
          },
        },
      },
    }),
  ]);

  return {
    items: rows.map((r) => ({
      id: r.id,
      sequence: r.sequence.toString(),
      actorId: r.actorId,
      actorName: r.actor.name,
      actorEmail: r.actor.email,
      action: r.action,
      documentId: r.documentId,
      documentName: r.document?.originalFilename ?? null,
      documentDeleted: Boolean(r.document?.deletedAt),
      metadata: r.metadata,
      ipAddress: r.ipAddress,
      previousHash: r.previousHash,
      currentHash: r.currentHash,
      createdAt: r.createdAt,
    })),
    pagination: {
      page: query.page,
      pageSize: query.pageSize,
      total,
      totalPages: Math.max(1, Math.ceil(total / query.pageSize)),
    },
  };
}
