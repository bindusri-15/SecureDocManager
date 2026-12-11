import { AppError, handleApiError, jsonNoStore } from "@/lib/http";
import { extractRequestAuditContext } from "@/lib/security/audit";
import { recordAuditEvent } from "@/lib/security/audit.server";
import { requireAuthenticatedContext } from "@/lib/security/session.server";
import { createSupabaseAdminClient } from "@/lib/supabase/admin";
import { updateProfileSchema } from "@/lib/validation";

export async function GET() {
  try {
    const ctx = await requireAuthenticatedContext();
    return jsonNoStore({ profile: ctx.profile });
  } catch (err) {
    return handleApiError(err);
  }
}

export async function PATCH(request: Request) {
  try {
    const ctx = await requireAuthenticatedContext();
    const auditCtx = extractRequestAuditContext(request);
    const body = await request.json();

    // Strict Zod schema rejects attempts to submit `role` or `is_active`
    const parsed = updateProfileSchema.parse(body);

    const admin = createSupabaseAdminClient();
    const { data, error } = await admin
      .from("profiles")
      .update({ full_name: parsed.fullName } as never)
      .eq("id", ctx.userId)
      .select("*")
      .single();

    if (error || !data) {
      throw new AppError(
        500,
        `Failed to update profile: ${error?.message ?? "Unknown error"}`
      );
    }

    await recordAuditEvent({
      actorId: ctx.userId,
      actorEmail: ctx.email,
      action: "profile.update",
      resourceType: "profile",
      resourceId: ctx.userId,
      status: "success",
      ipAddress: auditCtx.ipAddress,
      userAgent: auditCtx.userAgent,
      metadata: { full_name: parsed.fullName },
    });

    return jsonNoStore({ profile: data });
  } catch (err) {
    return handleApiError(err);
  }
}
