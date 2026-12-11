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
