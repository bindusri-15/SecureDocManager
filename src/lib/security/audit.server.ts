import "server-only";
import { createSupabaseAdminClient } from "@/lib/supabase/admin";
import type { AuditEventInput } from "@/lib/security/audit";
import type { AuditLogRecord } from "@/lib/types";

/**
 * Appends a tamper-evident, hash-chained entry via PostgreSQL `append_audit_log` RPC (G5).
 * Only callable on the server using service_role.
 */
export async function recordAuditEvent(
  event: AuditEventInput
): Promise<AuditLogRecord | null> {
  try {
    const admin = createSupabaseAdminClient();
    const { data, error } = await admin.rpc("append_audit_log", {
      p_actor_id: event.actorId,
      p_actor_email: event.actorEmail,
      p_action: event.action,
      p_resource_type: event.resourceType,
      p_resource_id: event.resourceId ?? null,
      p_status: event.status,
      p_ip_address: event.ipAddress ?? null,
      p_user_agent: event.userAgent ?? null,
      p_metadata: event.metadata ?? {},
    } as never);

    if (error) {
      console.error("[AUDIT_LOG_RPC_ERROR]", error.message);
      return null;
    }

    return data as AuditLogRecord;
  } catch (err) {
    console.error("[AUDIT_LOG_EXCEPTION]", err);
    return null;
  }
}
