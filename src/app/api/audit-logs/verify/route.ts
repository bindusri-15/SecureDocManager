import { AppError, handleApiError, jsonNoStore } from "@/lib/http";
import { extractRequestAuditContext } from "@/lib/security/audit";
import { recordAuditEvent } from "@/lib/security/audit.server";
import { assertAdminAccess } from "@/lib/security/authz";
import { requireAuthenticatedContext } from "@/lib/security/session.server";
import { createSupabaseAdminClient } from "@/lib/supabase/admin";
import type { AuditChainVerification } from "@/lib/types";

export async function GET(request: Request) {
  try {
    const ctx = await requireAuthenticatedContext();
    const auditCtx = extractRequestAuditContext(request);

    try {
      assertAdminAccess(ctx.profile);
    } catch (err) {
      await recordAuditEvent({
        actorId: ctx.userId,
        actorEmail: ctx.email,
        action: "audit.verify_denied",
        resourceType: "audit_logs",
        resourceId: null,
        status: "denied",
        ipAddress: auditCtx.ipAddress,
        userAgent: auditCtx.userAgent,
        metadata: { role: ctx.profile.role },
      });
      throw err;
    }

    const admin = createSupabaseAdminClient();
    const { data, error } = await admin.rpc("verify_audit_log_chain");
    if (error) {
      throw new AppError(
        500,
        `Audit chain verification failed: ${error.message}`
      );
    }

    const result = (
      Array.isArray(data) ? data[0] : data
    ) as AuditChainVerification | null;

    await recordAuditEvent({
      actorId: ctx.userId,
      actorEmail: ctx.email,
      action: "audit.verify_chain",
      resourceType: "audit_logs",
      resourceId: null,
      status: result?.is_valid ? "success" : "error",
      ipAddress: auditCtx.ipAddress,
      userAgent: auditCtx.userAgent,
      metadata: {
        is_valid: result?.is_valid ?? false,
        checked_rows: result?.checked_rows ?? 0,
      },
    });

    return jsonNoStore({
      verification: result ?? {
        is_valid: false,
        total_rows: 0,
        checked_rows: 0,
        first_broken_seq: null,
        failure_reason: "No verification output returned",
      },
    });
  } catch (err) {
    return handleApiError(err);
  }
}
