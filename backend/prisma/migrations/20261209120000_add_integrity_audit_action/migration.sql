-- Add INTEGRITY_CHECK_FAILED audit event type for document checksum mismatch detection
ALTER TYPE "AuditAction" ADD VALUE IF NOT EXISTS 'INTEGRITY_CHECK_FAILED';
