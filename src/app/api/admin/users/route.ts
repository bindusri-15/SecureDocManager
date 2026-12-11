import { AppError, handleApiError, jsonNoStore } from "@/lib/http";
import { extractRequestAuditContext } from "@/lib/security/audit";
import { recordAuditEvent } from "@/lib/security/audit.server";
import { assertAdminAccess } from "@/lib/security/authz";
import { requireAuthenticatedContext } from "@/lib/security/session.server";
import { createSupabaseAdminClient } from "@/lib/supabase/admin";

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
        action: "admin.users_list_denied",
        resourceType: "profile",
        resourceId: null,
        status: "denied",
        ipAddress: auditCtx.ipAddress,
        userAgent: auditCtx.userAgent,
        metadata: { role: ctx.profile.role },
      });
      throw err;
    }

    const admin = createSupabaseAdminClient();
    const { data, error } = await admin
      .from("profiles")
      .select("*")
      .order("created_at", { ascending: false });

    if (error) {
      throw new AppError(500, `Failed to list users: ${error.message}`);
    }

    return jsonNoStore({ users: data ?? [] });
  } catch (err) {
    return handleApiError(err);
  }
}
