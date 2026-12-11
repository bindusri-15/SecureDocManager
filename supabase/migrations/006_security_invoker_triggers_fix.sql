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
