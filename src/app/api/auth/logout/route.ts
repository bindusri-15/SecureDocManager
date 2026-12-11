import { createSupabaseServerClient } from "@/lib/supabase/server";
import { handleApiError, jsonNoStore } from "@/lib/http";
import { extractRequestAuditContext } from "@/lib/security/audit";
import { recordAuditEvent } from "@/lib/security/audit.server";

export async function POST(request: Request) {
  try {
    const supabase = await createSupabaseServerClient();
    const {
      data: { user },
    } = await supabase.auth.getUser();

    const auditCtx = extractRequestAuditContext(request);
    if (user) {
      await recordAuditEvent({
        actorId: user.id,
        actorEmail: user.email ?? null,
        action: "auth.logout",
        resourceType: "session",
        resourceId: user.id,
        status: "success",
        ipAddress: auditCtx.ipAddress,
        userAgent: auditCtx.userAgent,
      });
    }

    await supabase.auth.signOut();
    return jsonNoStore({ ok: true });
  } catch (err) {
    return handleApiError(err);
  }
}
