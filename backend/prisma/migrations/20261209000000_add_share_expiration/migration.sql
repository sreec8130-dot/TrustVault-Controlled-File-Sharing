-- Add share expiration timestamp and expiration audit event types
ALTER TYPE "AuditAction" ADD VALUE IF NOT EXISTS 'SHARE_EXPIRATION_SET';
ALTER TYPE "AuditAction" ADD VALUE IF NOT EXISTS 'SHARE_EXPIRATION_UPDATED';
ALTER TYPE "AuditAction" ADD VALUE IF NOT EXISTS 'ACCESS_DENIED_EXPIRED';

ALTER TABLE "Share" ADD COLUMN "expiresAt" TIMESTAMPTZ(6);

CREATE INDEX "Share_expiresAt_idx" ON "Share"("expiresAt");
