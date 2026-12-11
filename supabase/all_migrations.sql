-- ============================================================================
-- Migration 001: Core Schema, Signup Trigger & Privilege-Escalation Guards
-- SecureDocManager
-- ============================================================================

-- Enable required extensions in Supabase's extensions schema
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA extensions;

-- ----------------------------------------------------------------------------
-- 1. Profiles Table (links 1:1 with auth.users)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.profiles (
  id uuid PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
  email text NOT NULL UNIQUE,
  full_name text NOT NULL CHECK (char_length(trim(full_name)) BETWEEN 1 AND 120),
  role text NOT NULL DEFAULT 'owner' CHECK (role IN ('admin', 'owner', 'viewer')),
  is_active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_profiles_email ON public.profiles (lower(email));
CREATE INDEX IF NOT EXISTS idx_profiles_role ON public.profiles (role);

-- ----------------------------------------------------------------------------
-- 2. Documents Table (metadata for files stored in Supabase Private Storage)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.documents (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  title text NOT NULL CHECK (char_length(trim(title)) BETWEEN 1 AND 200),
  description text NOT NULL DEFAULT '' CHECK (char_length(description) <= 2000),
  file_name text NOT NULL CHECK (char_length(trim(file_name)) BETWEEN 1 AND 255),
  file_size bigint NOT NULL CHECK (file_size > 0 AND file_size <= 26214400),
  mime_type text NOT NULL CHECK (char_length(trim(mime_type)) BETWEEN 3 AND 150),
  storage_path text NOT NULL UNIQUE,
  sha256_checksum text NOT NULL CHECK (sha256_checksum ~ '^[a-f0-9]{64}$'),
  tags text[] NOT NULL DEFAULT '{}'::text[],
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_documents_owner_id ON public.documents (owner_id);
CREATE INDEX IF NOT EXISTS idx_documents_created_at ON public.documents (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_documents_tags ON public.documents USING gin (tags);

-- ----------------------------------------------------------------------------
-- 3. Document Shares Table (per-document viewer access grants)
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.document_shares (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  document_id uuid NOT NULL REFERENCES public.documents(id) ON DELETE CASCADE,
  shared_with_user_id uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  shared_by_user_id uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
  permission text NOT NULL DEFAULT 'viewer' CHECK (permission IN ('viewer')),
  can_view boolean NOT NULL DEFAULT false,
  can_download boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT uq_document_share_recipient UNIQUE (document_id, shared_with_user_id)
);

CREATE INDEX IF NOT EXISTS idx_document_shares_doc_id ON public.document_shares (document_id);
CREATE INDEX IF NOT EXISTS idx_document_shares_recipient ON public.document_shares (shared_with_user_id);

-- ----------------------------------------------------------------------------
-- 4. Updated-at timestamp trigger
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.set_updated_at()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
  NEW.updated_at := now();
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_profiles_updated_at ON public.profiles;
CREATE TRIGGER trg_profiles_updated_at
  BEFORE UPDATE ON public.profiles
  FOR EACH ROW
  EXECUTE FUNCTION public.set_updated_at();

DROP TRIGGER IF EXISTS trg_documents_updated_at ON public.documents;
CREATE TRIGGER trg_documents_updated_at
  BEFORE UPDATE ON public.documents
  FOR EACH ROW
  EXECUTE FUNCTION public.set_updated_at();

-- ----------------------------------------------------------------------------
-- 5. SECURITY DEFINER Authorization Helpers (prevent circular RLS recursion)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.is_active_user(uid uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.profiles p
    WHERE p.id = uid
      AND p.is_active = true
  );
$$;

CREATE OR REPLACE FUNCTION public.is_active_admin(uid uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.profiles p
    WHERE p.id = uid
      AND p.role = 'admin'
      AND p.is_active = true
  );
$$;

CREATE OR REPLACE FUNCTION public.can_upload_documents(uid uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.profiles p
    WHERE p.id = uid
      AND p.role IN ('admin', 'owner')
      AND p.is_active = true
  );
$$;

CREATE OR REPLACE FUNCTION public.is_document_owner(doc_id uuid, uid uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.documents d
    JOIN public.profiles p ON p.id = d.owner_id
    WHERE d.id = doc_id
      AND d.owner_id = uid
      AND p.is_active = true
  );
$$;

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

-- ----------------------------------------------------------------------------
-- 6. Auto-create Profile on Signup (ALWAYS assigns default role 'owner')
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.handle_new_user()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_full_name text;
BEGIN
  v_full_name := trim(coalesce(
    nullif(trim(NEW.raw_user_meta_data ->> 'full_name'), ''),
    nullif(split_part(coalesce(NEW.email, ''), '@', 1), ''),
    'User'
  ));

  INSERT INTO public.profiles (id, email, full_name, role, is_active)
  VALUES (
    NEW.id,
    lower(coalesce(NEW.email, NEW.id::text || '@unknown.local')),
    left(v_full_name, 120),
    'owner', -- Mandatory: newly registered users ALWAYS start as 'owner'
    true
  )
  ON CONFLICT (id) DO NOTHING;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
CREATE TRIGGER on_auth_user_created
  AFTER INSERT ON auth.users
  FOR EACH ROW
  EXECUTE FUNCTION public.handle_new_user();

-- ----------------------------------------------------------------------------
-- 7. Privilege-Escalation Guard on Profiles
--    - Blocks non-admins from changing role, is_active, or email
--    - Blocks admins from demoting or deactivating their own account
--    - Blocks non-admins from reassigning document owner_id
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.guard_profile_privilege_changes()
RETURNS trigger
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_actor uuid := auth.uid();
BEGIN
  -- Only trusted superuser / dashboard SQL / service_role bypasses non-admin column guards
  IF current_user IN ('postgres', 'supabase_admin', 'service_role') THEN
    RETURN NEW;
  END IF;

  IF NEW.role IS DISTINCT FROM OLD.role
     OR NEW.is_active IS DISTINCT FROM OLD.is_active
     OR NEW.email IS DISTINCT FROM OLD.email THEN
    IF NOT public.is_active_admin(v_actor) THEN
      RAISE EXCEPTION 'Only active admins may modify user roles, activation status, or email'
        USING ERRCODE = '42501';
    END IF;

    IF v_actor = OLD.id AND (NEW.role IS DISTINCT FROM OLD.role OR NEW.is_active IS DISTINCT FROM OLD.is_active) THEN
      RAISE EXCEPTION 'Admins cannot modify their own role or activation status'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_guard_profile_privilege_changes ON public.profiles;
CREATE TRIGGER trg_guard_profile_privilege_changes
  BEFORE UPDATE ON public.profiles
  FOR EACH ROW
  EXECUTE FUNCTION public.guard_profile_privilege_changes();

CREATE OR REPLACE FUNCTION public.guard_document_owner_change()
RETURNS trigger
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = public, pg_temp
AS $$
BEGIN
  IF current_user IN ('postgres', 'supabase_admin', 'service_role') THEN
    RETURN NEW;
  END IF;

  IF NEW.owner_id IS DISTINCT FROM OLD.owner_id AND NOT public.is_active_admin(auth.uid()) THEN
    RAISE EXCEPTION 'Only active admins may transfer document ownership'
      USING ERRCODE = '42501';
  END IF;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_guard_document_owner_change ON public.documents;
CREATE TRIGGER trg_guard_document_owner_change
  BEFORE UPDATE ON public.documents
  FOR EACH ROW
  EXECUTE FUNCTION public.guard_document_owner_change();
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
-- ============================================================================
-- Migration 003: Tamper-Evident, Append-Only Audit Logs (G5)
-- SecureDocManager
-- ============================================================================

CREATE TABLE IF NOT EXISTS public.audit_logs (
  seq_num bigint UNIQUE NOT NULL,
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  created_at timestamptz NOT NULL DEFAULT date_trunc('milliseconds', clock_timestamp()),
  actor_id uuid REFERENCES public.profiles(id) ON DELETE SET NULL,
  actor_email text,
  action text NOT NULL CHECK (char_length(trim(action)) BETWEEN 1 AND 100),
  resource_type text NOT NULL CHECK (char_length(trim(resource_type)) BETWEEN 1 AND 60),
  resource_id text,
  status text NOT NULL CHECK (status IN ('success', 'denied', 'error')),
  ip_address text,
  user_agent text,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  prev_hash text NOT NULL,
  row_hash text NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_seq_num ON public.audit_logs (seq_num DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_actor_id ON public.audit_logs (actor_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON public.audit_logs (action);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON public.audit_logs (created_at DESC);

-- Enable RLS
ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs FORCE ROW LEVEL SECURITY;

-- Strict privileges: clients cannot insert, update, delete, or truncate audit_logs
REVOKE ALL ON public.audit_logs FROM anon, authenticated;
GRANT SELECT ON public.audit_logs TO authenticated;

-- RLS read policy: admins can read all logs; active users can read their own actor logs
DROP POLICY IF EXISTS "audit_logs_select_admin_or_self" ON public.audit_logs;
CREATE POLICY "audit_logs_select_admin_or_self"
  ON public.audit_logs
  FOR SELECT
  TO authenticated
  USING (
    public.is_active_admin(auth.uid())
    OR (public.is_active_user(auth.uid()) AND actor_id = auth.uid())
  );

-- Explicit deny policies for writes from authenticated/anon clients
DROP POLICY IF EXISTS "audit_logs_insert_denied" ON public.audit_logs;
CREATE POLICY "audit_logs_insert_denied"
  ON public.audit_logs
  FOR INSERT
  TO authenticated
  WITH CHECK (false);

-- ----------------------------------------------------------------------------
-- Append-Only Enforcement Triggers (blocks UPDATE, DELETE, TRUNCATE)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.prevent_audit_log_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
  RAISE EXCEPTION 'audit_logs is append-only and tamper-evident; % is prohibited', TG_OP
    USING ERRCODE = '42501';
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_logs_no_update_delete ON public.audit_logs;
CREATE TRIGGER trg_audit_logs_no_update_delete
  BEFORE UPDATE OR DELETE ON public.audit_logs
  FOR EACH ROW
  EXECUTE FUNCTION public.prevent_audit_log_mutation();

DROP TRIGGER IF EXISTS trg_audit_logs_no_truncate ON public.audit_logs;
CREATE TRIGGER trg_audit_logs_no_truncate
  BEFORE TRUNCATE ON public.audit_logs
  FOR EACH STATEMENT
  EXECUTE FUNCTION public.prevent_audit_log_mutation();

-- ----------------------------------------------------------------------------
-- Canonical Hash Helper & Serialized Append RPC
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.compute_audit_row_hash(
  p_created_at timestamptz,
  p_actor_id uuid,
  p_actor_email text,
  p_action text,
  p_resource_type text,
  p_resource_id text,
  p_status text,
  p_ip_address text,
  p_user_agent text,
  p_metadata jsonb,
  p_prev_hash text
)
RETURNS text
LANGUAGE sql
IMMUTABLE
SET search_path = public, extensions, pg_temp
AS $$
  SELECT encode(
    extensions.digest(
      convert_to(
        concat_ws(
          '|',
          to_char(p_created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
          coalesce(p_actor_id::text, ''),
          coalesce(p_actor_email, ''),
          p_action,
          p_resource_type,
          coalesce(p_resource_id, ''),
          p_status,
          coalesce(p_ip_address, ''),
          coalesce(p_user_agent, ''),
          coalesce(p_metadata, '{}'::jsonb)::text,
          p_prev_hash
        ),
        'UTF8'
      ),
      'sha256'
    ),
    'hex'
  );
$$;

CREATE OR REPLACE FUNCTION public.append_audit_log(
  p_actor_id uuid,
  p_actor_email text,
  p_action text,
  p_resource_type text,
  p_resource_id text,
  p_status text,
  p_ip_address text DEFAULT NULL,
  p_user_agent text DEFAULT NULL,
  p_metadata jsonb DEFAULT '{}'::jsonb
)
RETURNS public.audit_logs
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
  v_prev_seq bigint;
  v_prev_hash text;
  v_now timestamptz;
  v_meta jsonb;
  v_row_hash text;
  v_inserted public.audit_logs;
BEGIN
  -- Serialize chain appends to guarantee a strict, gapless linear hash chain
  PERFORM pg_advisory_xact_lock(hashtext('public.audit_logs_chain_lock'));

  SELECT seq_num, row_hash
  INTO v_prev_seq, v_prev_hash
  FROM public.audit_logs
  ORDER BY seq_num DESC
  LIMIT 1;

  IF v_prev_hash IS NULL THEN
    v_prev_seq := 0;
    v_prev_hash := 'GENESIS';
  END IF;

  v_now := date_trunc('milliseconds', clock_timestamp());
  v_meta := coalesce(p_metadata, '{}'::jsonb);

  v_row_hash := public.compute_audit_row_hash(
    v_now,
    p_actor_id,
    p_actor_email,
    p_action,
    p_resource_type,
    p_resource_id,
    p_status,
    p_ip_address,
    p_user_agent,
    v_meta,
    v_prev_hash
  );

  INSERT INTO public.audit_logs (
    seq_num,
    created_at,
    actor_id,
    actor_email,
    action,
    resource_type,
    resource_id,
    status,
    ip_address,
    user_agent,
    metadata,
    prev_hash,
    row_hash
  )
  VALUES (
    v_prev_seq + 1,
    v_now,
    p_actor_id,
    p_actor_email,
    p_action,
    p_resource_type,
    p_resource_id,
    p_status,
    p_ip_address,
    p_user_agent,
    v_meta,
    v_prev_hash,
    v_row_hash
  )
  RETURNING * INTO v_inserted;

  RETURN v_inserted;
END;
$$;

-- Only server-side service_role (or postgres) can call append_audit_log
REVOKE ALL ON FUNCTION public.append_audit_log(uuid, text, text, text, text, text, text, text, jsonb) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.append_audit_log(uuid, text, text, text, text, text, text, text, jsonb) TO service_role;

-- ----------------------------------------------------------------------------
-- Tamper-Evident Chain Verification RPC (for Admins / Security Checks)
-- ----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.verify_audit_log_chain()
RETURNS TABLE (
  is_valid boolean,
  total_rows bigint,
  checked_rows bigint,
  first_broken_seq bigint,
  failure_reason text
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
  v_jwt_role text := coalesce(
    nullif(current_setting('request.jwt.claim.role', true), ''),
    nullif((nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'role'), ''),
    ''
  );
  v_rec public.audit_logs%ROWTYPE;
  v_expected_prev text := 'GENESIS';
  v_expected_seq bigint := 1;
  v_recomputed text;
  v_total bigint := 0;
  v_checked bigint := 0;
BEGIN
  IF v_jwt_role = 'authenticated' OR auth.uid() IS NOT NULL THEN
    IF NOT public.is_active_admin(auth.uid()) THEN
      RAISE EXCEPTION 'Only active admins can verify audit log chain integrity'
        USING ERRCODE = '42501';
    END IF;
  ELSIF v_jwt_role = 'anon' THEN
    RAISE EXCEPTION 'Only active admins can verify audit log chain integrity'
      USING ERRCODE = '42501';
  END IF;

  SELECT count(*) INTO v_total FROM public.audit_logs;

  FOR v_rec IN
    SELECT * FROM public.audit_logs ORDER BY seq_num ASC
  LOOP
    v_checked := v_checked + 1;

    IF v_rec.seq_num <> v_expected_seq THEN
      RETURN QUERY SELECT false, v_total, v_checked, v_rec.seq_num,
        format('Sequence gap detected: expected seq_num %s, found %s', v_expected_seq, v_rec.seq_num);
      RETURN;
    END IF;

    IF v_rec.prev_hash <> v_expected_prev THEN
      RETURN QUERY SELECT false, v_total, v_checked, v_rec.seq_num,
        format('Broken prev_hash link at seq_num %s', v_rec.seq_num);
      RETURN;
    END IF;

    v_recomputed := public.compute_audit_row_hash(
      v_rec.created_at,
      v_rec.actor_id,
      v_rec.actor_email,
      v_rec.action,
      v_rec.resource_type,
      v_rec.resource_id,
      v_rec.status,
      v_rec.ip_address,
      v_rec.user_agent,
      v_rec.metadata,
      v_rec.prev_hash
    );

    IF v_recomputed <> v_rec.row_hash THEN
      RETURN QUERY SELECT false, v_total, v_checked, v_rec.seq_num,
        format('Hash mismatch (tampered payload) at seq_num %s', v_rec.seq_num);
      RETURN;
    END IF;

    v_expected_prev := v_rec.row_hash;
    v_expected_seq := v_expected_seq + 1;
  END LOOP;

  RETURN QUERY SELECT true, v_total, v_checked, NULL::bigint, NULL::text;
END;
$$;

REVOKE ALL ON FUNCTION public.verify_audit_log_chain() FROM PUBLIC, anon;
GRANT EXECUTE ON FUNCTION public.verify_audit_log_chain() TO authenticated, service_role;
-- ============================================================================
-- Migration 004: Supabase Private Storage Bucket & Storage RLS Policies
-- SecureDocManager
-- ============================================================================

INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES (
  'documents',
  'documents',
  false, -- Strictly PRIVATE bucket: no public URLs
  26214400, -- 25 MB max file size
  ARRAY[
    'application/pdf',
    'text/plain',
    'text/csv',
    'text/markdown',
    'application/json',
    'image/png',
    'image/jpeg',
    'image/webp',
    'application/msword',
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    'application/vnd.openxmlformats-officedocument.presentationml.presentation'
  ]
)
ON CONFLICT (id) DO UPDATE
SET
  public = false,
  file_size_limit = EXCLUDED.file_size_limit,
  allowed_mime_types = EXCLUDED.allowed_mime_types;

-- Storage RLS on storage.objects
DROP POLICY IF EXISTS "storage_documents_select_authorized" ON storage.objects;
CREATE POLICY "storage_documents_select_authorized"
  ON storage.objects
  FOR SELECT
  TO authenticated
  USING (
    bucket_id = 'documents'
    AND public.is_active_user(auth.uid())
    AND EXISTS (
      SELECT 1
      FROM public.documents d
      WHERE d.storage_path = storage.objects.name
        AND (
          d.owner_id = auth.uid()
          OR public.has_document_share(d.id, auth.uid())
          OR public.is_active_admin(auth.uid())
        )
    )
  );

DROP POLICY IF EXISTS "storage_documents_insert_owner_folder" ON storage.objects;
CREATE POLICY "storage_documents_insert_owner_folder"
  ON storage.objects
  FOR INSERT
  TO authenticated
  WITH CHECK (
    bucket_id = 'documents'
    AND public.can_upload_documents(auth.uid())
    AND (storage.foldername(name))[1] = auth.uid()::text
  );

DROP POLICY IF EXISTS "storage_documents_delete_owner_or_admin" ON storage.objects;
CREATE POLICY "storage_documents_delete_owner_or_admin"
  ON storage.objects
  FOR DELETE
  TO authenticated
  USING (
    bucket_id = 'documents'
    AND public.is_active_user(auth.uid())
    AND (
      (storage.foldername(name))[1] = auth.uid()::text
      OR public.is_active_admin(auth.uid())
    )
  );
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
-- ============================================================================
-- Migration 006: Fix Trigger SECURITY INVOKER & Audit Verify Caller Check
-- SecureDocManager
-- Fixes privilege-escalation guard triggers so `current_user` reflects the real
-- calling role ('authenticated' vs 'service_role'/'postgres') instead of owner.
-- ============================================================================

CREATE OR REPLACE FUNCTION public.guard_profile_privilege_changes()
RETURNS trigger
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = public, pg_temp
AS $$
DECLARE
  v_actor uuid := auth.uid();
BEGIN
  IF current_user IN ('postgres', 'supabase_admin', 'service_role') THEN
    RETURN NEW;
  END IF;

  IF NEW.role IS DISTINCT FROM OLD.role
     OR NEW.is_active IS DISTINCT FROM OLD.is_active
     OR NEW.email IS DISTINCT FROM OLD.email THEN
    IF NOT public.is_active_admin(v_actor) THEN
      RAISE EXCEPTION 'Only active admins may modify user roles, activation status, or email'
        USING ERRCODE = '42501';
    END IF;

    IF v_actor = OLD.id AND (NEW.role IS DISTINCT FROM OLD.role OR NEW.is_active IS DISTINCT FROM OLD.is_active) THEN
      RAISE EXCEPTION 'Admins cannot modify their own role or activation status'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.guard_document_owner_change()
RETURNS trigger
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = public, pg_temp
AS $$
BEGIN
  IF current_user IN ('postgres', 'supabase_admin', 'service_role') THEN
    RETURN NEW;
  END IF;

  IF NEW.owner_id IS DISTINCT FROM OLD.owner_id AND NOT public.is_active_admin(auth.uid()) THEN
    RAISE EXCEPTION 'Only active admins may transfer document ownership'
      USING ERRCODE = '42501';
  END IF;

  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.verify_audit_log_chain()
RETURNS TABLE (
  is_valid boolean,
  total_rows bigint,
  checked_rows bigint,
  first_broken_seq bigint,
  failure_reason text
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public, extensions, pg_temp
AS $$
DECLARE
  v_jwt_role text := coalesce(
    nullif(current_setting('request.jwt.claim.role', true), ''),
    nullif((nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'role'), ''),
    ''
  );
  v_rec public.audit_logs%ROWTYPE;
  v_expected_prev text := 'GENESIS';
  v_expected_seq bigint := 1;
  v_recomputed text;
  v_total bigint := 0;
  v_checked bigint := 0;
BEGIN
  IF v_jwt_role = 'authenticated' OR auth.uid() IS NOT NULL THEN
    IF NOT public.is_active_admin(auth.uid()) THEN
      RAISE EXCEPTION 'Only active admins can verify audit log chain integrity'
        USING ERRCODE = '42501';
    END IF;
  ELSIF v_jwt_role = 'anon' THEN
    RAISE EXCEPTION 'Only active admins can verify audit log chain integrity'
      USING ERRCODE = '42501';
  END IF;

  SELECT count(*) INTO v_total FROM public.audit_logs;

  FOR v_rec IN
    SELECT * FROM public.audit_logs ORDER BY seq_num ASC
  LOOP
    v_checked := v_checked + 1;

    IF v_rec.seq_num <> v_expected_seq THEN
      RETURN QUERY SELECT false, v_total, v_checked, v_rec.seq_num,
        format('Sequence gap detected: expected seq_num %s, found %s', v_expected_seq, v_rec.seq_num);
      RETURN;
    END IF;

    IF v_rec.prev_hash <> v_expected_prev THEN
      RETURN QUERY SELECT false, v_total, v_checked, v_rec.seq_num,
        format('Broken prev_hash link at seq_num %s', v_rec.seq_num);
      RETURN;
    END IF;

    v_recomputed := public.compute_audit_row_hash(
      v_rec.created_at,
      v_rec.actor_id,
      v_rec.actor_email,
      v_rec.action,
      v_rec.resource_type,
      v_rec.resource_id,
      v_rec.status,
      v_rec.ip_address,
      v_rec.user_agent,
      v_rec.metadata,
      v_rec.prev_hash
    );

    IF v_recomputed <> v_rec.row_hash THEN
      RETURN QUERY SELECT false, v_total, v_checked, v_rec.seq_num,
        format('Hash mismatch (tampered payload) at seq_num %s', v_rec.seq_num);
      RETURN;
    END IF;

    v_expected_prev := v_rec.row_hash;
    v_expected_seq := v_expected_seq + 1;
  END LOOP;

  RETURN QUERY SELECT true, v_total, v_checked, NULL::bigint, NULL::text;
END;
$$;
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
