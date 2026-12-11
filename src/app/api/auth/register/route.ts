import { handleApiError, jsonNoStore } from "@/lib/http";
import { extractRequestAuditContext } from "@/lib/security/audit";
import { registerUser } from "@/lib/security/auth-service";
import { getAuthGateway } from "@/lib/security/supabase-auth-gateway.server";

export async function POST(request: Request) {
  try {
    const body = await request.json().catch(() => ({}));
    const auditCtx = extractRequestAuditContext(request);
    const gateway = getAuthGateway();

    const result = await registerUser(gateway, body, auditCtx);

    return jsonNoStore(
      {
        ok: true,
        user: {
          id: result.userId,
          email: result.email,
          role: result.profile.role,
          full_name: result.profile.full_name,
        },
        requiresEmailConfirmation: result.requiresEmailConfirmation,
      },
      201
    );
  } catch (err) {
    return handleApiError(err);
  }
}
