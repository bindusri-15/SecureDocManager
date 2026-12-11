import { handleApiError, jsonNoStore } from "@/lib/http";
import { extractRequestAuditContext } from "@/lib/security/audit";
import { loginUser } from "@/lib/security/auth-service";
import { getAuthGateway } from "@/lib/security/supabase-auth-gateway.server";

export async function POST(request: Request) {
  try {
    const body = await request.json().catch(() => ({}));
    const auditCtx = extractRequestAuditContext(request);
    const gateway = getAuthGateway();

    const { profile } = await loginUser(gateway, body, auditCtx);

    return jsonNoStore({
      ok: true,
      user: {
        id: profile.id,
        email: profile.email,
        role: profile.role,
        full_name: profile.full_name,
      },
    });
  } catch (err) {
    return handleApiError(err);
  }
}
