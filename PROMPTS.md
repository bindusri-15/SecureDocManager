# Engineering & Security Prompt Log – SecureDocManager

This document summarizes the staged engineering, security, and verification prompts used to build **SecureDocManager**.

## Stage 0 – Requirements Analysis & Architecture Planning
- Analyzed functional requirements (Auth, Dashboard, Document CRUD, Sharing, RBAC with `admin`/`owner`/`viewer`, Permission Management, Audit Logs, Search/Filter, Profile Management).
- Defined mandatory security invariants:
  - **G1**: Server-side authorization on every document operation + PostgreSQL RLS defense-in-depth.
  - **G2**: Immediate permission revocation via live DB checks and server-proxied `no-store` streaming (no long-lived signed URLs).
  - **G4**: Strict owner/admin-only enforcement for share, revoke, metadata update, and delete.
  - **G5**: Append-only `audit_logs` with `BEFORE UPDATE OR DELETE / TRUNCATE` triggers and serialized SHA-256 hash chaining (`prev_hash` → `row_hash`).

## Stage 1 – Project Scaffold & Environment Isolation
- Scaffolded Next.js 16 (App Router, TypeScript, Tailwind CSS v4, ESLint) in `d:\trust_Vault`.
- Configured HTTP security headers (CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, HSTS) and disabled `cacheComponents` in `next.config.ts`.
- Isolated `SUPABASE_SERVICE_ROLE_KEY` behind `import "server-only"` (`src/lib/env.server.ts`).

## Stage 2 – PostgreSQL Schema, RLS, Audit Hash Chain & Private Storage
- Authored SQL migrations `001`–`005` in `supabase/migrations/` and combined `supabase/all_migrations.sql`:
  - `001_schema_and_auth_triggers.sql`: `profiles`, `documents`, `document_shares`, `SECURITY DEFINER` non-recursive helpers, `handle_new_user()` defaulting new users to `'owner'`, and privilege-escalation triggers.
  - `002_rls_policies.sql`: Forced RLS across all operational tables.
  - `003_audit_logs_hash_chain.sql`: Append-only `audit_logs`, `pg_advisory_xact_lock`-serialized `append_audit_log()`, and `verify_audit_log_chain()`.
  - `004_private_storage.sql`: Private `documents` bucket (`public = false`, 25 MB limit, MIME allowlist) and Storage RLS.
  - `005_table_grants.sql`: Least-privilege `GRANT`/`REVOKE` permissions for `anon`, `authenticated`, and `service_role`.

## Stage 3 – Backend Security Layer & API Routes
- Implemented `src/proxy.ts` (Next.js 16 session proxy), Supabase SSR/browser/admin clients, Zod schemas (`src/lib/validation.ts`), authorization core (`src/lib/security/authz.ts`), document service (`src/lib/security/documents-service.ts`), auth service (`src/lib/security/auth-service.ts`), and 15 RESTful API Route Handlers under `src/app/api/**`.

## Stage 4 – Responsive Frontend UI
- Implemented Landing, Login (`/login`), Register (`/register`), Responsive Sidebar Shell (`AppShell.tsx`), Dashboard (`/dashboard`), My Documents (`/documents`), Shared With Me (`/shared`), Admin User Management (`/admin/users`), Audit Logs & Chain Verifier (`/audit-logs`), and Profile Management (`/profile`).

## Stage 5 – Security Testing, Diagnostics & Threat Modeling
- Created automated Vitest suites (`tests/security.test.ts`, `tests/auth-registration.test.ts`, `tests/api-routes.test.ts`), live Supabase verification scripts (`scripts/verify-supabase.mjs`, `tests/live-supabase.mjs`), `THREATS.md`, `PROMPTS.md`, and `README.md`.
