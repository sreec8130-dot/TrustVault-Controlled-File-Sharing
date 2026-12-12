# TrustVault: Controlled File Sharing

**TrustVault: Controlled File Sharing – A Secure Document Sharing Platform with Real-Time Access Revocation and Tamper-Evident Audit Logging.**

> *"Your documents. Your control. Your trust."*

---

## Overview

TrustVault: Controlled File Sharing is a full-stack, security-first document exchange platform built for zero-trust access control, immediate server-enforced revocation, private object storage, and cryptographic auditability.

### Core Security Guarantees
- **G1 — Zero Unauthorized Access:** Centralized, deny-by-default server-side authorization evaluated against live PostgreSQL state on every request.
- **G2 — Immediate Access Revocation:** Revoking a share updates PostgreSQL transactionally; all subsequent view, download, metadata, and shared-list requests fail immediately (`Cache-Control: no-store`, zero presigned S3 URLs).
- **G3 — Strict Permission Enforcement:** `VIEW` recipients can inspect documents inline via authenticated streaming with restrictive CSP headers and cannot call `/download`; `DOWNLOAD` recipients can view and download.
- **G4 — Owner-Only Management:** Only document owners (or authorized admins per policy) can share, modify permissions, revoke access, soft-delete, or inspect document audit histories.
- **G5 — Append-Only, Tamper-Evident Audit Trail:** `LOGIN`, `UPLOAD`, `SHARE`, `REVOKE`, `VIEW`, `DOWNLOAD`, and `DELETE` events are persisted transactionally in a serialized SHA-256 hash chain protected by PostgreSQL triggers (`trg_audit_log_immutable`).

---

## Architecture & Tech Stack

| Layer | Technology |
| --- | --- |
| **Frontend** | React 19, TypeScript, Vite, Tailwind CSS v4, Lucide React |
| **Backend** | Node.js, Express.js, TypeScript, Zod, Helmet, Multer v2 |
| **Database** | PostgreSQL 16, Prisma ORM, SQL triggers & partial unique indexes |
| **Auth & Security** | Argon2id, PostgreSQL-backed sessions, `HttpOnly` + `SameSite=Strict` cookies, per-session `X-CSRF-Token`, `express-rate-limit` |
| **Storage** | Private Supabase Storage (`@supabase/supabase-js` backend-only, private bucket `ciphernest-private`) |
| **Testing** | Vitest, Supertest |

### Trust Boundaries & Important Security Notes
- **Revocation Boundary:** Server-side revocation immediately terminates all future server access (`/api/documents/:id`, `/view`, `/download`, `/shared`) and invalidates shared links. It cannot retrieve files already downloaded or erase screenshots/content captured while access was valid.
- **Audit Chain DBA Boundary:** SHA-256 hash chaining and PostgreSQL `BEFORE UPDATE OR DELETE` triggers block application-level tampering and detect modified or deleted records. However, a privileged database superuser could disable triggers and rewrite the entire chain from genesis unless checkpoints (`/api/admin/audit/verify` signed via `AUDIT_ANCHOR_HMAC_SECRET`) are exported to external immutable storage.

---

## Repository Structure

```text
├── .env.example
├── docker-compose.yml              # Local PostgreSQL 16 + MinIO private S3
├── package.json                    # Workspace helper scripts
├── THREATS.md                      # Threat model & security controls
├── PROMPTS.md                      # AI engineering & review log
├── backend/
│   ├── prisma/
│   │   ├── schema.prisma
│   │   └── migrations/20261208000000_init/migration.sql
│   └── src/
│       ├── app.ts / server.ts
│       ├── config/env.ts           # Strict Zod environment validation
│       ├── db/prisma.ts
│       ├── middleware/             # auth, csrf, rateLimit
│       ├── services/               # auth, session, storage, authorization, document, share, audit
│       ├── validation/             # Zod schemas + magic-byte file validator
│       ├── routes/                 # auth, users, documents, audit, admin
│       └── __tests__/              # Phase 1-6 tests + security.g1-g5.test.ts
└── frontend/
    └── src/
        ├── components/             # AppShell, CipherNestLogo, ProtectedRoute, ShareDocumentModal
        ├── contexts/AuthContext.tsx
        ├── lib/api.ts              # Credentialed fetch with in-memory CSRF token
        └── pages/                  # All 15 pages
```

---

## Environment Variables

Copy `.env.example` to `.env` (and `backend/.env` if running backend commands directly from `backend/`):

| Variable | Description |
| --- | --- |
| `NODE_ENV` | `development`, `test`, or `production` |
| `PORT` | Backend HTTP port (default `4000`) |
| `FRONTEND_ORIGIN` | Allowed CORS & Origin header URL (e.g. `http://localhost:5173`) |
| `TRUST_PROXY` | Set `true` behind TLS-terminating reverse proxy |
| `DATABASE_URL` | PostgreSQL connection string |
| `SESSION_SECRET` | Random secret (`>= 32` characters) |
| `SESSION_TTL_HOURS` | Session lifetime in hours (`1–168`, default `12`) |
| `COOKIE_SECURE` | Must be `true` in `production` (HTTPS) |
| `LOGIN_RATE_LIMIT_WINDOW_MS` | Rate limit window in ms (default `900000`) |
| `LOGIN_RATE_LIMIT_MAX_ATTEMPTS` | Max login attempts per window (default `10`) |
| `SUPABASE_URL` | Supabase project URL (`https://<ref>.supabase.co`) |
| `SUPABASE_SECRET_KEY` | Backend-only Supabase secret/service-role key (never expose to frontend) |
| `SUPABASE_BUCKET` | Private Supabase Storage bucket name (default `ciphernest-private`) |
| `MAX_UPLOAD_SIZE_BYTES` | Upload size cap in bytes (default `10485760` = 10 MB) |
| `AUDIT_ANCHOR_HMAC_SECRET` | Optional (`>= 32` chars) HMAC secret for signing audit checkpoints |

---

## Local Setup & Running

### 1. Start PostgreSQL & Private MinIO Storage
```bash
docker compose up -d
```
*(Alternatively, supply your own PostgreSQL 16+ database and private S3-compatible bucket in `.env`.)*

### 2. Install Dependencies & Apply Migrations
```bash
npm --prefix backend install
npm --prefix frontend install
npm run prisma:generate
npm run prisma:migrate:deploy
```

### 3. Run Development Servers
```bash
# Terminal 1 (API on :4000)
npm run dev:backend

# Terminal 2 (Frontend on :5173 with /api proxy)
npm run dev:frontend
```

---

## Testing

### Unit & HTTP Boundary Suite
```bash
npm --prefix backend test
npm --prefix backend run test:security
```

### Full Live PostgreSQL + Private Supabase Storage Integration Tests (G1–G5)
To execute the live database, trigger, and private Supabase Storage tests, ensure `backend/.env` is configured and migrations are applied, then run:
```powershell
$env:RUN_SUPABASE_INTEGRATION_TESTS="true"
npm --prefix backend test
```

---

## REST API Reference

### Health
- `GET /api/health` — Returns service and PostgreSQL connectivity status (`200` / `503`).

### Authentication & Profile
- `POST /api/auth/register` — Register standard `USER` account (`201`). Rejects client-supplied `role`.
- `POST /api/auth/login` — Authenticate with Argon2id, rotate session, record `LOGIN` audit (`200`).
- `POST /api/auth/logout` — CSRF-protected; destroys DB session and clears cookie (`200`).
- `GET /api/auth/me` — Returns current authenticated user + CSRF token (`200`).
- `GET /api/users/me` — Returns current user profile (`200`).
- `PATCH /api/users/me` — CSRF-protected; updates display name and/or password (rotates all sessions on password change).

### Documents, Viewing & Sharing
- `POST /api/documents/upload` — CSRF-protected multipart upload (`file`), magic-byte validated, private S3 storage + `UPLOAD` audit (`201`).
- `GET /api/documents/owned` — Paginated/filterable documents owned by caller (`200`).
- `GET /api/documents/shared` — Paginated/filterable documents actively shared with caller (`200`).
- `GET /api/documents/:id` — Authorized metadata and effective permission (`200` / `403` / `404`).
- `GET /api/documents/:id/view` — Authorized inline stream (`no-store`, `nosniff`, CSP) + `VIEW` audit (`200` / `403` / `404`).
- `GET /api/documents/:id/download` — Authorized attachment download (blocked for `VIEW` recipients) + `DOWNLOAD` audit (`200` / `403` / `404`).
- `DELETE /api/documents/:id` — CSRF-protected soft-delete + revoke active shares + `DELETE` audit + S3 object purge (`200`).
- `POST /api/documents/:id/share` — CSRF-protected; owner/admin grants `VIEW` or `DOWNLOAD` share + `SHARE` audit (`201`).
- `GET /api/documents/:id/shares` — Owner/admin lists active and revoked shares (`200`).
- `PATCH /api/documents/:id/shares/:shareId` — CSRF-protected; owner/admin updates active share permission (`200`).
- `DELETE /api/documents/:id/shares/:shareId` — CSRF-protected; immediate revocation + `REVOKE` audit (`200`).

### Audit & Administration (Read-Only Audit)
- `GET /api/documents/:id/audit` — Owner/admin document audit history (`200` / `403`).
- `GET /api/audit/my-documents` — Owner-scoped audit log across caller's documents (`200`).
- `GET /api/admin/users` — Admin user list (`200`).
- `PATCH /api/admin/users/:id/role` — Admin role update (`USER` | `ADMIN`), blocks self-demotion (`200`).
- `GET /api/admin/audit` — Admin global audit log with action, document, date, and pagination filters (`200`).
- `GET /api/admin/audit/verify` — Admin full SHA-256 hash-chain verification and signed checkpoint report (`200`).

---

## Production Deployment Checklist

1. **Managed PostgreSQL:** Provision PostgreSQL 16+ with SSL required (`?sslmode=require`), and configure a non-superuser application database role with `REVOKE UPDATE, DELETE, TRUNCATE ON "AuditLog"`.
2. **Private S3 Bucket:** Block all public access, disable public bucket policies/ACLs, and enable server-side encryption (SSE-S3 / KMS).
3. **HTTPS & Cookies:** Terminate TLS at reverse proxy/load balancer, set `NODE_ENV=production`, `COOKIE_SECURE=true`, `TRUST_PROXY=true`, and set `FRONTEND_ORIGIN` to the exact HTTPS origin.
4. **Build & Migrate:**
   ```bash
   npm run build
   npm run prisma:migrate:deploy
   npm --prefix backend start
   ```
5. **External Audit Anchoring:** Schedule a periodic job calling `/api/admin/audit/verify` (with `AUDIT_ANCHOR_HMAC_SECRET` set) and archive `{ latestSequence, latestHash, signature }` to external write-once storage.
