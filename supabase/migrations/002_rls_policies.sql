-- ============================================================================
-- Migration 002: Row-Level Security (RLS) Policies for G1, G2, and G4
-- SecureDocManager
-- ============================================================================

ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.document_shares ENABLE ROW LEVEL SECURITY;

-- Force RLS even for table owner where applicable (service_role bypasses RLS by design)
ALTER TABLE public.profiles FORCE ROW LEVEL SECURITY;
ALTER TABLE public.documents FORCE ROW LEVEL SECURITY;
ALTER TABLE public.document_shares FORCE ROW LEVEL SECURITY;

-- ----------------------------------------------------------------------------
-- Profiles Policies
-- ----------------------------------------------------------------------------
DROP POLICY IF EXISTS "profiles_select_authenticated" ON public.profiles;
CREATE POLICY "profiles_select_authenticated"
  ON public.profiles
  FOR SELECT
  TO authenticated
  USING (
    auth.uid() = id
    OR public.is_active_admin(auth.uid())
    OR public.is_active_user(auth.uid())
  );

-- Direct client INSERT into profiles is blocked; handled exclusively by auth.users trigger
DROP POLICY IF EXISTS "profiles_insert_denied" ON public.profiles;
CREATE POLICY "profiles_insert_denied"
  ON public.profiles
  FOR INSERT
  TO authenticated
  WITH CHECK (false);

-- Active users can update their own profile; active admins can update any profile
-- (role / is_active protection is enforced by trg_guard_profile_privilege_changes)
DROP POLICY IF EXISTS "profiles_update_self_or_admin" ON public.profiles;
CREATE POLICY "profiles_update_self_or_admin"
  ON public.profiles
  FOR UPDATE
  TO authenticated
  USING (
    (auth.uid() = id AND public.is_active_user(auth.uid()))
    OR public.is_active_admin(auth.uid())
  )
  WITH CHECK (
    (auth.uid() = id AND public.is_active_user(auth.uid()))
    OR public.is_active_admin(auth.uid())
  );

-- ----------------------------------------------------------------------------
-- Documents Policies (G1, G2, G4)
-- ----------------------------------------------------------------------------
DROP POLICY IF EXISTS "documents_select_authorized" ON public.documents;
CREATE POLICY "documents_select_authorized"
  ON public.documents
  FOR SELECT
  TO authenticated
  USING (
    public.is_active_user(auth.uid())
    AND (
      owner_id = auth.uid()
      OR public.has_document_share(id, auth.uid())
      OR public.is_active_admin(auth.uid())
    )
  );

DROP POLICY IF EXISTS "documents_insert_owner_or_admin" ON public.documents;
CREATE POLICY "documents_insert_owner_or_admin"
  ON public.documents
  FOR INSERT
  TO authenticated
  WITH CHECK (
    owner_id = auth.uid()
    AND public.can_upload_documents(auth.uid())
  );

DROP POLICY IF EXISTS "documents_update_owner_or_admin" ON public.documents;
CREATE POLICY "documents_update_owner_or_admin"
  ON public.documents
  FOR UPDATE
  TO authenticated
  USING (
    public.is_active_user(auth.uid())
    AND (
      owner_id = auth.uid()
      OR public.is_active_admin(auth.uid())
    )
  )
  WITH CHECK (
    public.is_active_user(auth.uid())
    AND (
      owner_id = auth.uid()
      OR public.is_active_admin(auth.uid())
    )
  );

DROP POLICY IF EXISTS "documents_delete_owner_or_admin" ON public.documents;
CREATE POLICY "documents_delete_owner_or_admin"
  ON public.documents
  FOR DELETE
  TO authenticated
  USING (
    public.is_active_user(auth.uid())
    AND (
      owner_id = auth.uid()
      OR public.is_active_admin(auth.uid())
    )
  );

-- ----------------------------------------------------------------------------
-- Document Shares Policies (G2 immediate revocation, G4 owner/admin only)
-- ----------------------------------------------------------------------------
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

DROP POLICY IF EXISTS "document_shares_insert_owner_or_admin" ON public.document_shares;
CREATE POLICY "document_shares_insert_owner_or_admin"
  ON public.document_shares
  FOR INSERT
  TO authenticated
  WITH CHECK (
    public.is_active_user(auth.uid())
    AND shared_by_user_id = auth.uid()
    AND (
      public.is_document_owner(document_id, auth.uid())
      OR public.is_active_admin(auth.uid())
    )
  );

DROP POLICY IF EXISTS "document_shares_delete_owner_or_admin" ON public.document_shares;
CREATE POLICY "document_shares_delete_owner_or_admin"
  ON public.document_shares
  FOR DELETE
  TO authenticated
  USING (
    public.is_active_user(auth.uid())
    AND (
      public.is_document_owner(document_id, auth.uid())
      OR public.is_active_admin(auth.uid())
    )
  );
