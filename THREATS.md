# TrustVault: Controlled File Sharing Threat Model & Security Controls (`THREATS.md`)

## 1. Overview & Assets

**TrustVault: Controlled File Sharing** protects confidential documents exchanged between authenticated users with immediate server-enforced revocation and tamper-evident audit logging.

### Primary Protected Assets
1. **Document Payloads:** Confidential files stored in private Supabase Storage (`SUPABASE_BUCKET`, default `ciphernest-private`) under server-generated keys (`Document.objectKey`).
2. **Document Metadata & Sharing State:** `Document` and `Share` records in PostgreSQL defining ownership and active `VIEW` / `DOWNLOAD` permissions.
3. **Authentication Credentials & Sessions:** Argon2id password hashes (`User.passwordHash`), opaque session tokens (`Session.tokenHash`), and per-session CSRF secrets (`Session.csrfSecret`).
4. **Audit Trail (`AuditLog`):** Sequential, SHA-256 hash-chained records of security-critical operations (`LOGIN`, `UPLOAD`, `SHARE`, `REVOKE`, `VIEW`, `DOWNLOAD`, `DELETE`).
5. **Infrastructure Secrets:** `DATABASE_URL`, `SESSION_SECRET`, `SUPABASE_SECRET_KEY`, and `AUDIT_ANCHOR_HMAC_SECRET`.

---

## 2. Trust Boundaries & Attack Surfaces

### Trust Boundaries
1. **Browser Client <-> Express API (`HTTPS`):** All browser input (route parameters, JSON payloads, filenames, MIME headers, cookies) is **untrusted**. Authorization, permission evaluation, and file inspection occur strictly on the server.
2. **Express API <-> PostgreSQL:** The application relies on parameterized Prisma queries, database `CHECK` constraints, partial unique indexes, and triggers (`trg_share_owner_consistency`, `trg_audit_log_immutable`).
   - **Audit Chain DBA Boundary:** Hash chaining detects record edits, reordering, and middle-row deletion, and PostgreSQL triggers block `UPDATE`/`DELETE` for standard roles. However, a privileged database superuser with permission to disable triggers or rewrite the entire `AuditLog` table from `sequence = 1` could forge a new valid chain. To close this boundary in production, deploy with a dedicated non-superuser PostgreSQL application role (`REVOKE UPDATE, DELETE, TRUNCATE ON "AuditLog"`) and periodically anchor signed checkpoints (`/api/admin/audit/verify` using `AUDIT_ANCHOR_HMAC_SECRET`) to external write-once storage.
3. **Express API <-> Private S3 Object Storage:** Storage buckets are strictly private with zero public access and zero presigned URLs. Clients never receive `objectKey`, bucket names, or storage credentials.
4. **Post-Delivery Client Boundary (Revocation Scope):** Immediate server revocation guarantees that all future `/api/documents/:id`, `/view`, `/download`, and `/shared` requests fail as soon as the revoke transaction commits. Revocation **cannot** delete files already downloaded to a recipient's local disk or prevent screenshots/content captured while the user held valid `VIEW` or `DOWNLOAD` access.

### Primary Attack Surfaces
- Authentication & session endpoints (`/api/auth/*`, `/api/users/me`)
- Document upload & streaming endpoints (`/api/documents/upload`, `/:id`, `/:id/view`, `/:id/download`)
- Sharing & revocation endpoints (`/api/documents/:id/share*`)
- Audit & admin endpoints (`/api/documents/:id/audit`, `/api/audit/my-documents`, `/api/admin/*`)

---

## 3. Threat Analysis & Verified Controls

### Threat 1: Insecure Direct Object Reference (IDOR)
1. **Attack Scenario:** Authenticated User C guesses or swaps a document UUID in `GET /api/documents/:id`, `GET /api/documents/:id/view`, `GET /api/documents/:id/download`, or `GET /api/documents/:id/audit`, or swaps a `shareId` in `DELETE /api/documents/:id/shares/:shareId`.
2. **Impact:** Unauthorized disclosure of confidential documents, metadata, or audit histories, or unauthorized share manipulation.
3. **Prevention:** Centralized deny-by-default authorization (`authorizeDocumentAccess` and `evaluateDocumentPolicy`) evaluates `req.auth.user.id` against `Document.ownerId` and active non-revoked `Share` rows on every request. Share mutations verify `share.documentId === ctx.document.id`.
4. **Relevant Implementation:**
   - `backend/src/services/authorizationService.ts` (`authorizeDocumentAccess`, `evaluateDocumentPolicy`)
   - `backend/src/services/shareService.ts` (`updateSharePermission`, `revokeDocumentShare`)
   - `backend/src/routes/documentRoutes.ts`
5. **Test Proving Protection:**
   - Executed unit/HTTP tests: `backend/src/__tests__/phase4.authorization.test.ts` and `backend/src/__tests__/security.g1-g5.test.ts` (`G1-G5 Baseline Security Controls`).
   - Live DB/S3 integration tests (requires `TEST_DATABASE_URL` & `TEST_S3_ENABLED=true`): `G1` & `G4` in `backend/src/__tests__/security.g1-g5.test.ts`.

### Threat 2: Broken Access Control & Admin Overreach
1. **Attack Scenario:** A `VIEW` recipient calls `/api/documents/:id/download` directly bypassing hidden UI buttons; a recipient tries to share, revoke, or delete a shared document; or an Admin attempts silent viewing of unshared user documents.
2. **Impact:** Bypass of read-only restrictions, unauthorized data exfiltration, or unauthorized destruction/sharing of user files.
3. **Prevention:** Separate server-side operation checks (`VIEW_DOCUMENT`, `DOWNLOAD_DOCUMENT`, `MANAGE_SHARES`, `DELETE_DOCUMENT`, `READ_AUDIT`) enforce strict least-privilege rules. Admins can govern sharing, moderate deletions, and inspect audit logs/integrity, but cannot view/download private document payloads without an explicit active share.
4. **Relevant Implementation:**
   - `backend/src/services/authorizationService.ts` (`evaluateDocumentPolicy`)
   - `backend/src/middleware/authMiddleware.ts` (`requireAuth`, `requireRole`)
5. **Test Proving Protection:**
   - Executed unit tests: `backend/src/__tests__/phase4.authorization.test.ts` (`enforces strict VIEW permission boundaries`, `enforces DOWNLOAD permission without granting owner management or audit access`, `enforces least-privilege admin policy`).
   - Live DB/S3 integration tests: `G3` & `G4` in `backend/src/__tests__/security.g1-g5.test.ts`.

### Threat 3: Session Hijacking, Fixation & Token Leakage
1. **Attack Scenario:** An attacker reads `localStorage` via XSS, plants a pre-known session cookie before a victim logs in (session fixation), uses an expired session cookie, or dumps the `Session` database table to hijack active sessions.
2. **Impact:** Complete account takeover.
3. **Prevention:**
   - Zero auth tokens in `localStorage` (`frontend/src/lib/api.ts` stores only the CSRF token in memory).
   - Cookies use `HttpOnly`, `SameSite=Strict`, and `Secure` (required in production by `parseEnv`).
   - PostgreSQL `Session.tokenHash` stores `SHA-256(rawToken)` rather than raw cookies.
   - `createSessionInTx` deletes any incoming prior session token and issues a fresh 256-bit CSPRNG token on login/registration, and `updateUserProfile` destroys all user sessions upon password change.
4. **Relevant Implementation:**
   - `backend/src/services/sessionService.ts` (`createSessionInTx`, `validateSessionToken`, `destroySessionByRawToken`, `destroyAllSessionsForUser`)
   - `backend/src/utils/crypto.ts` (`generateOpaqueToken`, `sha256Hex`)
   - `backend/src/config/env.ts` (`parseEnv`)
5. **Test Proving Protection:**
   - Executed tests: `backend/src/__tests__/phase1.test.ts` (`COOKIE_SECURE` check) and `backend/src/__tests__/phase2.auth.test.ts` (crypto/token tests, 401 checks).
   - Live DB integration test: `phase2.auth.test.ts` (`Phase 2 DB Integration`) & `security.g1-g5.test.ts` (expired session check).

### Threat 4: Unauthorized Direct Storage Access & Signed/Public URL Leakage
1. **Attack Scenario:** An attacker enumerates Supabase Storage public URLs or reuses a previously issued signed URL after their document access has been revoked.
2. **Impact:** Permanent bypass of server-side authorization and access revocation.
3. **Prevention:** The `ciphernest-private` Supabase bucket is strictly private, `storageService.ts` never calls `getPublicUrl` or `createSignedUrl`, `SUPABASE_SECRET_KEY` is never exposed to the frontend, `objectKey` is never returned in any API response, and all bytes stream exclusively through authenticated Express endpoints with `Cache-Control: no-store, no-cache, must-revalidate, private`.
4. **Relevant Implementation:**
   - `backend/src/services/storageService.ts` (`generatePrivateObjectKey`, `putPrivateObject`, `getPrivateObjectStream`, `deletePrivateObject`)
   - `backend/src/routes/documentRoutes.ts` (`/view`, `/download`)
5. **Test Proving Protection:**
   - Executed tests: `backend/src/__tests__/phase3.upload.test.ts`, `backend/src/__tests__/supabase.storage.test.ts` (asserts no `getPublicUrl`/`createSignedUrl`, no frontend `SUPABASE_SECRET_KEY`).
   - Live Supabase tests: `supabase.storage.test.ts` (verifies direct public URL returns non-OK and revoked access blocks `/view` and `/download`).

### Threat 5: Privilege / Role Escalation
1. **Attack Scenario:** A user submits `{"role": "ADMIN"}` in `POST /api/auth/register` or `PATCH /api/users/me`, or calls `/api/admin/*` as a standard `USER`.
2. **Impact:** Unauthorized administrative control over users, roles, and global audit logs.
3. **Prevention:** `registerSchema` and `updateProfileSchema` use Zod `.strict()` to reject unexpected `role` keys (`400`), `registerUser` hardcodes `Role.USER`, and `adminRoutes` enforces `requireAuth` + `requireRole(Role.ADMIN)` on every route while blocking self-demotion.
4. **Relevant Implementation:**
   - `backend/src/validation/authSchemas.ts`
   - `backend/src/services/authService.ts` (`registerUser`, `updateUserRoleByAdmin`)
   - `backend/src/routes/adminRoutes.ts`
5. **Test Proving Protection:**
   - Executed tests: `backend/src/__tests__/phase2.auth.test.ts` (`rejects client-supplied role escalation`, `rejects registration payload containing role=ADMIN with HTTP 400`, `requireRole` middleware test).

### Threat 6: Revocation Bypass
1. **Attack Scenario:** After an owner revokes User B's share, User B replays previously copied `/api/documents/:id`, `/view`, or `/download` URLs, or relies on stale browser/CDN cache.
2. **Impact:** Continued unauthorized access to confidential documents post-revocation.
3. **Prevention:** `revokeDocumentShare` sets `isActive: false` and `revokedAt: now` transactionally; `authorizeDocumentAccess` queries live PostgreSQL state on every request (`isActive: true, revokedAt: null`); and streaming responses include `Cache-Control: no-store, no-cache, must-revalidate, private` and `Pragma: no-cache`.
4. **Relevant Implementation:**
   - `backend/src/services/shareService.ts` (`revokeDocumentShare`)
   - `backend/src/services/authorizationService.ts` (`authorizeDocumentAccess`)
   - `backend/src/routes/documentRoutes.ts`
5. **Test Proving Protection:**
   - Executed policy tests: `backend/src/__tests__/phase4.authorization.test.ts` (`denies revoked shares`).
   - Live DB/S3 tests: `G2` in `backend/src/__tests__/security.g1-g5.test.ts` and `phase5.sharing.test.ts`.

### Threat 7: Audit Log Tampering & Deletion
1. **Attack Scenario:** An attacker or rogue endpoint modifies or deletes an `AuditLog` entry to hide unauthorized document access or share revocation.
2. **Impact:** Loss of forensic non-repudiation and compliance integrity.
3. **Prevention:**
   - Zero `PUT`, `PATCH`, or `DELETE` audit API endpoints exist.
   - PostgreSQL trigger `trg_audit_log_immutable` raises an exception on any `UPDATE` or `DELETE` against `"AuditLog"`, backed by `REVOKE UPDATE, DELETE, TRUNCATE ON "AuditLog" FROM PUBLIC`.
   - Every record is linked via `previousHash` + `currentHash = SHA256(previousHash + "\n" + canonicalPayload)` and contiguous `sequence`.
   - `verifyFullAuditChain` detects modified payloads, sequence gaps, and broken links, with optional `HMAC-SHA256` checkpoint signing (`AUDIT_ANCHOR_HMAC_SECRET`).
4. **Relevant Implementation:**
   - `backend/prisma/migrations/20261208000000_init/migration.sql` (`trg_audit_log_immutable`)
   - `backend/src/services/auditService.ts` (`appendAuditLog`, `verifyAuditRecordList`, `verifyFullAuditChain`)
   - `backend/src/routes/auditRoutes.ts`, `backend/src/routes/adminRoutes.ts`
5. **Test Proving Protection:**
   - Executed tests: `backend/src/__tests__/phase1.test.ts`, `backend/src/__tests__/phase6.audit.test.ts` (tamper detection & route method inspection), `backend/src/__tests__/security.g1-g5.test.ts`.
   - Live DB trigger tests: `phase6.audit.test.ts` and `G5` in `security.g1-g5.test.ts`.

### Threat 8: Race Conditions (Hash Chain Forking & Duplicate Shares)
1. **Attack Scenario:** Concurrent requests (parallel document views or simultaneous share creations) attempt to read the same `AuditLog` head hash or insert duplicate active `Share` records.
2. **Impact:** Broken or forked hash chains, or duplicate active share records where revoking one leaves another active.
3. **Prevention:**
   - `appendAuditLog` acquires `pg_advisory_xact_lock(hashtext('ciphernest_audit_chain_lock_v1'))` inside the database transaction to serialize chain sequence/hash calculation.
   - Partial unique index `Share_active_document_recipient_key` enforces at most one active share per `(documentId, recipientId)` at the PostgreSQL engine level, paired with transactional duplicate checks.
4. **Relevant Implementation:**
   - `backend/src/services/auditService.ts` (`appendAuditLog`)
   - `backend/prisma/migrations/20261208000000_init/migration.sql` (`Share_active_document_recipient_key`)
   - `backend/src/services/shareService.ts` (`createDocumentShare`)
5. **Test Proving Protection:**
   - Executed test: `phase1.test.ts` (verifies partial unique index in migration SQL).
   - Live DB concurrency tests: `phase6.audit.test.ts` and `G5` in `security.g1-g5.test.ts` (`Promise.all` concurrent views).

### Threat 9: Cross-Site Request Forgery (CSRF)
1. **Attack Scenario:** A malicious third-party website triggers state-changing `POST`/`PATCH`/`DELETE` requests (sharing, revoking, deleting, password change, logout) using the victim's ambient browser session cookie.
2. **Impact:** Unauthorized document sharing, access revocation, deletion, or account modification.
3. **Prevention:** `SameSite=Strict` session cookies, CORS restricted to `FRONTEND_ORIGIN`, `requireAllowedOrigin` check on pre-auth endpoints, and `requireCsrf` validating per-session `X-CSRF-Token` via `crypto.timingSafeEqual` on all authenticated mutations.
4. **Relevant Implementation:**
   - `backend/src/middleware/csrfMiddleware.ts` (`requireCsrf`, `requireAllowedOrigin`)
   - `backend/src/services/sessionService.ts` (`getSessionCookieOptions`)
   - `frontend/src/lib/api.ts`
5. **Test Proving Protection:**
   - Executed tests: `backend/src/__tests__/phase2.auth.test.ts` (`blocks cross-origin auth requests`, `enforces requireCsrf and requireRole middleware strictly`).

### Threat 10: Path Traversal & Object-Key Manipulation
1. **Attack Scenario:** An attacker uploads a file named `../../etc/passwd` or `..\config.json` or injects null bytes (`doc\0.pdf`) hoping to overwrite server paths or target arbitrary storage keys.
2. **Impact:** Arbitrary file read/write in object storage or filesystem traversal.
3. **Prevention:** `sanitizeOriginalFilename` rejects `..`, `/`, `\`, null bytes, and control chars; `generatePrivateObjectKey` generates pure server-side keys (`vault/YYYYMMDD/<uuid>-<32-hex>`) that never embed user filenames.
4. **Relevant Implementation:**
   - `backend/src/validation/fileValidation.ts` (`sanitizeOriginalFilename`)
   - `backend/src/services/storageService.ts` (`generatePrivateObjectKey`)
5. **Test Proving Protection:**
   - Executed tests: `backend/src/__tests__/phase3.upload.test.ts` (`rejects path traversal and null bytes in filenames`, `generates unpredictable private object keys`).

### Threat 11: Malicious File Uploads & Stored XSS
1. **Attack Scenario:** An attacker uploads an `.svg` or `.html` script payload, renames an executable or PDF to `.png`/`.txt` (MIME spoofing), uploads malformed JSON, or sends empty/oversized files to trigger DoS.
2. **Impact:** Stored XSS on inline document view, application crashes, or storage exhaustion.
3. **Prevention:** Allowlist-only extensions (explicitly blocking `.html`, `.svg`, `.js`, `.exe`, etc.), magic-byte inspection via `file-type`, strict UTF-8 & JSON validation for text formats, `multer` v2 size/field/file count caps (`MAX_UPLOAD_SIZE_BYTES`), and `Content-Security-Policy` + `X-Content-Type-Options: nosniff` on `/view`.
4. **Relevant Implementation:**
   - `backend/src/validation/fileValidation.ts` (`validateUploadedFile`)
   - `backend/src/routes/documentRoutes.ts` (`handleSingleUpload`, `/view` headers)
5. **Test Proving Protection:**
   - Executed tests: `backend/src/__tests__/phase3.upload.test.ts` (disallowed extensions, magic-byte MIME mismatch, invalid JSON, empty & oversized file rejection).
