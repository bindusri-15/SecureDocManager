-- ============================================================================
-- Migration 007: Granular View & Download Permissions for Document Sharing
-- SecureDocManager
-- Enforces deny-by-default permissions (can_view=false, can_download=false)
-- at PostgreSQL schema, helper function, and RLS levels.
-- ============================================================================

ALTER TABLE public.document_shares
  ADD COLUMN IF NOT EXISTS can_view boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS can_download boolean NOT NULL DEFAULT false;

-- Update read helper: shared recipient has read access ONLY when can_view = true
CREATE OR REPLACE FUNCTION public.has_document_share(doc_id uuid, uid uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.document_shares s
    JOIN public.profiles p ON p.id = s.shared_with_user_id
    WHERE s.document_id = doc_id
      AND s.shared_with_user_id = uid
      AND s.can_view = true
      AND p.is_active = true
  );
$$;

-- Download helper: requires BOTH can_view = true AND can_download = true
CREATE OR REPLACE FUNCTION public.has_document_download_permission(doc_id uuid, uid uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.document_shares s
    JOIN public.profiles p ON p.id = s.shared_with_user_id
    WHERE s.document_id = doc_id
      AND s.shared_with_user_id = uid
      AND s.can_view = true
      AND s.can_download = true
      AND p.is_active = true
  );
$$;

-- Update document_shares SELECT RLS: recipients only see shares where can_view = true;
-- document owners and active admins see all shares for management.
DROP POLICY IF EXISTS "document_shares_select_authorized" ON public.document_shares;
CREATE POLICY "document_shares_select_authorized"
  ON public.document_shares
  FOR SELECT
  TO authenticated
  USING (
    public.is_active_user(auth.uid())
    AND (
      (shared_with_user_id = auth.uid() AND can_view = true)
      OR public.is_document_owner(document_id, auth.uid())
      OR public.is_active_admin(auth.uid())
    )
  );

-- Allow document owners or active admins to update can_view / can_download permissions
DROP POLICY IF EXISTS "document_shares_update_owner_or_admin" ON public.document_shares;
CREATE POLICY "document_shares_update_owner_or_admin"
  ON public.document_shares
  FOR UPDATE
  TO authenticated
  USING (
    public.is_active_user(auth.uid())
    AND (
      public.is_document_owner(document_id, auth.uid())
      OR public.is_active_admin(auth.uid())
    )
  )
  WITH CHECK (
    public.is_active_user(auth.uid())
    AND (
      public.is_document_owner(document_id, auth.uid())
      OR public.is_active_admin(auth.uid())
    )
  );

GRANT UPDATE ON public.document_shares TO authenticated;
