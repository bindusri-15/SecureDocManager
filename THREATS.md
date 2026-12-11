# Threat Model – SecureDocManager

## 1. System Assets & Trust Boundaries

### Protected Assets
1. **Confidential Documents (`storage.objects` in private `documents` bucket + `public.documents`)**: Binary files and metadata uploaded by Owners and Admins.
2. **Access Control Lists (`public.document_shares`)**: Per-document sharing grants defining which Viewer accounts may read/download specific documents.
3. **Identity & Privilege State (`auth.users`, `public.profiles`)**: User credentials, `role` (`admin`, `owner`, `viewer`), and `is_active` status.
4. **Tamper-Evident Audit Trail (`public.audit_logs`)**: Sequenced, SHA-256 hash-chained log of all authentication, document, share, and administrative events.
5. **Service Credentials (`SUPABASE_SERVICE_ROLE_KEY`)**: Server-only privileged secret key.

### Trust Boundaries
- **Boundary 1 (Browser ↔ Next.js Server)**: Untrusted client inputs, cookies, query strings, multipart file uploads, and headers cross into Next.js `proxy.ts` and Route Handlers (`/api/**`).
- **Boundary 2 (Next.js Server ↔ Supabase Auth & PostgreSQL/Storage)**: Authenticated requests verified via `supabase.auth.getUser()`, enforced via server-side authorization (`src/lib/security/authz.ts`) AND PostgreSQL Row-Level Security (`002_rls_policies.sql`).
- **Boundary 3 (Direct Client ↔ Supabase PostgREST/Storage)**: Protected by `anon` privilege revocation (`005_table_grants.sql`), strict RLS policies (`002_rls_policies.sql`, `004_private_storage.sql`), and database triggers (`001_schema_and_auth_triggers.sql`, `003_audit_logs_hash_chain.sql`).

---

## 2. Mandatory Security Requirements Mapping

| ID | Requirement | Primary Controls |
| :--- | :--- | :--- |
| **G1** | Server-side authorization for every document operation | `requireAuthenticatedContext()` verifies JWT via `supabase.auth.getUser()` and checks `profiles.is_active`. Every document endpoint enforces `assertCanUploadDocument`, `assertDocumentReadAccess`, or `assertDocumentManageAccess` backed by PostgreSQL RLS (`002_rls_policies.sql`). |
| **G2** | Immediate permission revocation | Zero permission caching and zero long-lived signed URLs. `/api/documents/[id]/content` queries live `document_shares` & `profiles.is_active` on every request and returns `Cache-Control: private, no-store, no-cache, must-revalidate, max-age=0`. Deleting a share causes immediate `403` on the next request. |
| **G4** | Only document owners or authorized admins can share, revoke, or delete | `assertDocumentManageAccess()` and RLS policies on `documents` & `document_shares` allow mutations/deletes/shares strictly for `document.owner_id === actor.id` or active `admin`. Shared `viewer` accounts receive `403`. |
| **G5** | Tamper-evident, append-only audit logs | `audit_logs` revokes `INSERT`/`UPDATE`/`DELETE`/`TRUNCATE` from `anon`/`authenticated`, enforces `BEFORE UPDATE OR DELETE` and `BEFORE TRUNCATE` triggers raising SQLSTATE `42501`, and appends exclusively via `append_audit_log()` (`SECURITY DEFINER` + `pg_advisory_xact_lock`) computing SHA-256 `prev_hash` → `row_hash`. Admins can run `verify_audit_log_chain()`. |

---

## 3. STRIDE Threat Analysis & Mitigations

| Category | Threat Scenario | Mitigation Implemented | Verification |
| :--- | :--- | :--- | :--- |
| **Spoofing** | Attacker spoofs `x-user-id` header or forged session cookie to impersonate an owner or admin. | Server ignores client identity headers; `requireAuthenticatedContext()` validates the session JWT against Supabase Auth (`getUser()`) and loads live `profiles`. | `tests/api-routes.test.ts` (`401` on unauthenticated calls). |
| **Spoofing / Redirect** | Open redirect via `?next=//evil.com` after login. | `src/app/login/page.tsx` restricts `nextPath` to relative paths (`startsWith("/") && !startsWith("//")`). | Code inspection & login flow. |
| **Tampering** | User modifies `role: 'admin'` during registration, via `PATCH /api/profile`, or directly against PostgREST. | 1. `handle_new_user()` trigger hardcodes `role = 'owner'`.<br>2. `updateProfileSchema` uses Zod `.strict()` to reject unexpected fields.<br>3. `guard_profile_privilege_changes()` trigger raises `42501` if non-admin attempts to change `role`, `is_active`, or `email`. | `tests/auth-registration.test.ts`, `tests/security.test.ts`, `tests/api-routes.test.ts`, `tests/live-supabase.mjs`. |
| **Tampering** | Malicious actor or compromised client alters or deletes `audit_logs` entries to hide unauthorized access. | `REVOKE UPDATE, DELETE, TRUNCATE` + `trg_audit_logs_no_update_delete` + `trg_audit_logs_no_truncate` + SHA-256 hash chain verified by `verify_audit_log_chain()`. | `tests/security.test.ts`, `tests/live-supabase.mjs`. |
| **Tampering / XSS** | Attacker uploads `image/svg+xml` or `text/html` with embedded `<script>` or uses `../../` path traversal in filename. | `ALLOWED_MIME_SET` excludes SVG/HTML/executables; `sanitizeFileName()` strips path segments and control chars; content endpoint serves `X-Content-Type-Options: nosniff` and strict CSP (`object-src 'none'`). | `tests/security.test.ts`. |
| **Information Disclosure** | Revoked user continues downloading a document using a previously issued signed URL or browser cache. | No signed URLs are issued to clients; binary streams go through `/api/documents/[id]/content` with live DB checks and `Cache-Control: private, no-store, no-cache, must-revalidate, max-age=0`. | `tests/security.test.ts`, `tests/api-routes.test.ts`, `tests/live-supabase.mjs`. |
| **Information Disclosure** | `SUPABASE_SERVICE_ROLE_KEY` accidentally bundled into client JS. | Secret key is read only in `src/lib/env.server.ts` and `src/lib/supabase/admin.ts`, both guarded by `import "server-only"`. | `tests/security.test.ts` static check. |
| **Elevation of Privilege** | Shared `viewer` attempts to share, revoke, edit, or delete a shared document; or Admin attempts self-demotion/self-suspension. | `assertDocumentManageAccess` + RLS block non-owner/non-admin mutations (`403`); `assertAdminCanModifyTarget` + `guard_profile_privilege_changes()` block admin self-modification. | `tests/security.test.ts`, `tests/api-routes.test.ts`. |
| **Denial of Service** | Oversized file upload or PostgREST filter injection in search query. | 25 MB size cap enforced in Zod/file validator and Supabase Storage bucket (`file_size_limit = 26214400`); search query sanitized via `sanitizePostgrestLike()`. | `tests/security.test.ts`, `004_private_storage.sql`. |

---

## 4. Residual Risks & Operational Recommendations
1. **Rate Limiting at Edge/WAF**: Next.js API routes rely on Supabase Auth built-in rate limiting for login/signup; deploying behind Vercel/Cloudflare WAF or adding Redis-backed rate limiting on `/api/auth/*` and `/api/documents/[id]/content` is recommended for high-traffic production.
2. **External Audit Log Anchoring**: While PostgreSQL triggers and SHA-256 chaining detect tampering inside the database, a database superuser (`postgres`) could theoretically truncate and rebuild the entire table from scratch; shipping daily `row_hash` checkpoints to an external immutable WORM store (e.g., S3 Object Lock) eliminates even superuser truncation risk.
3. **Antivirus Scanning**: Uploaded binaries are checksummed (`sha256_checksum`) and MIME-allowlisted; integrating async ClamAV/malware scanning prior to marking files clean is recommended for untrusted external uploaders.
