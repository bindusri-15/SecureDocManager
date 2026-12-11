-- ============================================================================
-- Migration 005: Explicit Table & Schema Privileges for Supabase Roles
-- SecureDocManager
-- Fixes 42501 permission denied errors when default privileges are not set
-- for service_role / authenticated on custom tables.
-- ============================================================================

GRANT USAGE ON SCHEMA public TO anon, authenticated, service_role;

-- Revoke all direct table access from anonymous users
REVOKE ALL ON public.profiles, public.documents, public.document_shares, public.audit_logs FROM anon;

-- Grant backend service_role full CRUD on operational tables (RLS bypassed by service_role)
GRANT SELECT, INSERT, UPDATE, DELETE ON public.profiles TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.documents TO service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.document_shares TO service_role;

-- G5: service_role can read audit_logs and append only via SECURITY DEFINER append_audit_log()
GRANT SELECT ON public.audit_logs TO service_role;

-- Grant authenticated users strictly RLS-governed privileges
GRANT SELECT, UPDATE ON public.profiles TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.documents TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.document_shares TO authenticated;
GRANT SELECT ON public.audit_logs TO authenticated;
