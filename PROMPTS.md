# AI Engineering & Security Review Log (`PROMPTS.md`)

This log documents how AI assistance was used across Phases 1–9 of **TrustVault: Controlled File Sharing**, including prompts, generated design proposals, issues discovered during testing/auditing, and explicit manual/architectural decisions.

---

## 1. Prompts Used

1. **Initial Architecture & Phase 1 Prompt:**
   Full TrustVault specification requesting workspace inspection, architecture/database/security design, and phased implementation starting with Phase 1 (project setup, Prisma schema, PostgreSQL migrations).
2. **Phase Gate Approvals (`yes`):**
   Sequential approvals after verifying each phase's files, typechecks, builds, and tests across Phases 2 through 9:
   - Phase 2: Authentication & Session Management
   - Phase 3: Private Document Upload & Storage
   - Phase 4: Server-Side Authorization & Document Viewing
   - Phase 5: Sharing, Permission Enforcement & Immediate Revocation
   - Phase 6: Append-Only, Tamper-Evident Audit Logging
   - Phase 7: Dashboards, Document Management & Audit UI
   - Phase 8: Security Integration Tests for G1–G5
   - Phase 9: Security Documentation (`THREATS.md`, `PROMPTS.md`, `README.md`)

---

## 2. What AI Suggested & Implemented

- **Monorepo Layout:** Separate `backend/` (Express + TypeScript + Prisma + Vitest + Supertest) and `frontend/` (React 19 + Vite + Tailwind CSS + Lucide icons) packages with `docker-compose.yml` for PostgreSQL 16 and MinIO.
- **Database Integrity Layer:** Prisma models (`User`, `Session`, `Document`, `Share`, `AuditLog`) reinforced in SQL (`migration.sql`) with `CHECK` constraints, a partial unique index for active shares, an owner-consistency trigger on `Share`, and an append-only immutability trigger on `AuditLog`.
- **Security Services:** Argon2id password hashing with dummy-hash timing mitigation, SHA-256 hashed session tokens, synchronizer-token CSRF middleware, magic-byte upload inspection, centralized `evaluateDocumentPolicy` / `authorizeDocumentAccess`, and advisory-locked SHA-256 hash-chain auditing.

---

## 3. Issues Caught, Incomplete Outputs & Fixes Applied

1. **Vulnerable / Deprecated Multipart & Validation Dependencies (Phase 1):**
   - *What happened:* Initial `backend/package.json` specified `multer@1.4.5-lts.2`, `file-type@20.3.0`, and `zod@3.24.2`. `npm install` and `npm audit` flagged `multer` 1.x deprecation and DoS advisories in `multer <=2.4.0`, `file-type <=21.3.1`, and `zod <4.6.6`.
   - *Fix:* Upgraded `multer`, `file-type`, and `zod` to latest patched versions and re-verified with `npm audit --omit=dev` (leaving only 4 dev-CLI transitive advisories under `@prisma/config`).
2. **Test Collection Env Ordering Bug (Phase 2):**
   - *What happened:* In `phase2.auth.test.ts`, `createApp()` was initially invoked at the top level of `describe.runIf(hasTestDatabase)` during Vitest collection before `beforeAll` loaded test environment variables, causing Zod `parseEnv` to throw.
   - *Fix:* Moved `createApp()` inside the `it(...)` test block and verified all tests passed.
3. **Express Route Ordering Hazard Prevented (Phase 5):**
   - *What happened:* `GET /api/documents/shared` shares the `/api/documents` prefix with `GET /api/documents/:id` (which enforces UUID validation).
   - *Fix:* Registered `/shared` strictly ahead of `/:id` and verified in `phase5.sharing.test.ts` that unauthenticated `/api/documents/shared` returns `401` rather than `400 Invalid document ID`.
4. **Audit Retention Policy vs. Earlier Deleted-Doc Assertion (Phase 6):**
   - *What happened:* Updating `evaluateDocumentPolicy` to preserve `READ_AUDIT` for owners/admins after soft-deletion (`deletedAt !== null`) caused a Phase 4 unit test (`phase4.authorization.test.ts`) to fail because it previously expected `false` for all operations on deleted documents.
   - *Fix:* Updated the test expectation to assert `READ_AUDIT` remains allowed for owners/admins on soft-deleted documents while all content/share/delete operations remain `false`.
5. **Admin Middleware Ordering vs. Non-Existent Mutation Route Test (Phase 6):**
   - *What happened:* `phase6.audit.test.ts` initially asserted `404` for unauthenticated `DELETE /api/admin/audit`, which actually returned `401` because `adminRoutes` applies `requireAuth` and `requireRole("ADMIN")` globally via `router.use`.
   - *Fix:* Updated the test to assert `401` on unauthenticated calls AND directly inspect Express `router.stack` across `adminRoutes`, `auditRoutes`, and `documentRoutes` to prove all `*audit*` endpoints register only `GET` handlers.
6. **Local Environment Gap (No PostgreSQL / Docker Installed):**
   - *What happened:* Inspecting the Windows environment showed Node.js v24.12.0 is available, while PostgreSQL and Docker are not installed locally.
   - *Decision:* Avoided mocking the database or storage layer in production code. Guarded live PostgreSQL + storage integration suites behind `RUN_SUPABASE_INTEGRATION_TESTS=true`, and reported executed vs. skipped test counts transparently at every phase.
7. **Storage Migration from S3 Adapter to Private Supabase Storage:**
   - *User request:* Migrated private file storage from `@aws-sdk/client-s3` to `@supabase/supabase-js` targeting a private Supabase bucket (`ciphernest-private`), reading backend-only credentials (`SUPABASE_URL`, `SUPABASE_SECRET_KEY`, `SUPABASE_BUCKET`) from `backend/.env` without ever calling `getPublicUrl` or `createSignedUrl`.
   - *Implementation & Verification:* Replaced `storageService.ts` and `env.ts` storage schema, added `supabase.storage.test.ts` verifying static invariants and live private-storage + revocation behavior.

---

## 4. Key Architectural Security Decisions Made

1. **Hashed Session Identifiers (`Session.tokenHash`):** Store `SHA-256(cookieToken)` in PostgreSQL rather than raw tokens so a read-only database compromise cannot directly hijack active user sessions.
2. **Explicit Contiguous Audit `sequence` under Advisory Lock:** Acquire `pg_advisory_xact_lock` and assign `sequence = lastSequence + 1` inside the transaction rather than relying solely on `BIGSERIAL` increments, preventing false sequence-gap alerts when unrelated transactions roll back.
3. **Least-Privilege Admin Content Policy:** Admins can govern sharing, perform administrative deletion, and inspect audit trails/chain verification, but cannot silently view or download private user file payloads unless explicitly shared.
4. **Soft-Delete + Private Object Purge:** Deleting a document marks `deletedAt` and revokes active shares while retaining `Document.id` so `AuditLog` foreign keys stay intact, while purging confidential bytes from private Supabase Storage.
