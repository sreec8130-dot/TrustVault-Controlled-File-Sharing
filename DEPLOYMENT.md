# TrustVault: Controlled File Sharing Production Deployment Guide

This guide describes how to deploy **TrustVault: Controlled File Sharing** with hosted PostgreSQL, private S3-compatible object storage, HTTPS, secure cookies, and hardened database permissions.

---

## 1. Prerequisites

1. **Hosted PostgreSQL 16+ Database** (e.g., AWS RDS, Neon, Supabase, Render PostgreSQL, Railway) with SSL enabled (`?sslmode=require`).
2. **Private Supabase Storage Bucket (`ciphernest-private`):**
   - Create a **private** bucket named `ciphernest-private` in Supabase Storage (`Public bucket` unchecked).
   - Keep `SUPABASE_SECRET_KEY` strictly on the backend (`backend/.env` or secret manager)—never expose it in Vite `VITE_*` variables or frontend code.
3. **HTTPS Domain & TLS Termination** (Cloudflare, AWS ALB, Nginx/Caddy, Render, or Fly.io).

---

## 2. Production Environment Variables

Configure these secrets in your hosting provider's secret manager (never commit `.env`):

```env
NODE_ENV=production
PORT=4000
FRONTEND_ORIGIN=https://trust-vault-controlled-file-sharing.vercel.app
CORS_ORIGINS=https://trustvault-controlled-file-sharing.onrender.com,http://localhost:5173
TRUST_PROXY=true
SERVE_FRONTEND=false

DATABASE_URL=postgresql://trustvault_app:<STRONG_PASSWORD>@<DB_HOST>:5432/trustvault?schema=public&sslmode=require

SESSION_SECRET=<64_CHAR_RANDOM_HEX>
SESSION_TTL_HOURS=12
COOKIE_SECURE=true

LOGIN_RATE_LIMIT_WINDOW_MS=900000
LOGIN_RATE_LIMIT_MAX_ATTEMPTS=10

SUPABASE_URL=https://<PROJECT_REF>.supabase.co
SUPABASE_SECRET_KEY=<SUPABASE_SECRET_OR_SERVICE_ROLE_KEY>
SUPABASE_BUCKET=ciphernest-private

MAX_UPLOAD_SIZE_BYTES=10485760
AUDIT_ANCHOR_HMAC_SECRET=<64_CHAR_RANDOM_HEX>
```

> **Note on Cookies:** `COOKIE_SECURE=true` is enforced at startup whenever `NODE_ENV=production`. Set `TRUST_PROXY=true` when behind a TLS-terminating proxy so `req.ip` and rate limiting work accurately. Serving the frontend on the same origin (`SERVE_FRONTEND=true`) ensures `SameSite=Strict` cookies operate cleanly without cross-site cookie drops.

---

## 3. Database Migration & Role Hardening

Run migrations using your admin/migration connection string first:
```bash
npm run prisma:generate
npm run prisma:migrate:deploy
```

Then apply least-privilege role separation using [harden_app_role.sql](file:///d:/snovasys%20proj/backend/prisma/sql/harden_app_role.sql) so the runtime `DATABASE_URL` connects as `trustvault_app` (non-superuser, non-owner, `SELECT`/`INSERT`-only on `"AuditLog"`):
```bash
psql "$MIGRATION_DATABASE_URL" -f backend/prisma/sql/harden_app_role.sql
```

---

## 4. Build & Start Commands

### Native Node.js Deployment
```bash
npm --prefix backend ci
npm --prefix frontend ci
npm run build
npm run prisma:migrate:deploy
npm start
```

### Single-Origin Container Deployment
```bash
docker build -t trustvault:prod .
docker run -d \
  --name trustvault \
  --env-file .env.production \
  -p 4000:4000 \
  trustvault:prod
```

---

## 5. Health Check & External Audit Anchoring

1. **Health Probe:** Point your load balancer health check to `GET /api/health` (`200 OK` when PostgreSQL responds, `503` if degraded).
2. **External Audit Checkpointing:** Schedule an authenticated admin job or secure cron to call `GET /api/admin/audit/verify` and ship the HMAC-signed checkpoint (`{ latestSequence, latestHash, signature, verifiedAt }`) to an external append-only log or WORM bucket so even a full database compromise cannot silently rewrite historical audit entries.
