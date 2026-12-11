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
