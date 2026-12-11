import { AppError, handleApiError, jsonNoStore } from "@/lib/http";
import { extractRequestAuditContext } from "@/lib/security/audit";
import { recordAuditEvent } from "@/lib/security/audit.server";
import { assertAdminCanModifyTarget } from "@/lib/security/authz";
import { requireAuthenticatedContext } from "@/lib/security/session.server";
import { createSupabaseAdminClient } from "@/lib/supabase/admin";
import type { UserProfile } from "@/lib/types";
import { adminUpdateUserSchema, uuidSchema } from "@/lib/validation";

export async function PATCH(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  try {
    const ctx = await requireAuthenticatedContext();
    const auditCtx = extractRequestAuditContext(request);
    const { id } = await context.params;
    const targetUserId = uuidSchema.parse(id);

    try {
      assertAdminCanModifyTarget(ctx.profile, targetUserId);
    } catch (err) {
      await recordAuditEvent({
        actorId: ctx.userId,
        actorEmail: ctx.email,
        action: "admin.user_update_denied",
        resourceType: "profile",
        resourceId: targetUserId,
        status: "denied",
        ipAddress: auditCtx.ipAddress,
        userAgent: auditCtx.userAgent,
        metadata: { role: ctx.profile.role },
      });
      throw err;
    }

    const body = adminUpdateUserSchema.parse(await request.json());
    const admin = createSupabaseAdminClient();

    const { data: existing, error: fetchError } = await admin
      .from("profiles")
      .select("*")
      .eq("id", targetUserId)
      .maybeSingle();

    if (fetchError) {
      throw new AppError(500, `Failed to load user: ${fetchError.message}`);
    }
    if (!existing) {
      throw new AppError(404, "Target user not found", "USER_NOT_FOUND");
    }

    const prev = existing as UserProfile;
    const patch: Partial<Pick<UserProfile, "role" | "is_active">> = {};
    if (body.role !== undefined) patch.role = body.role;
    if (body.isActive !== undefined) patch.is_active = body.isActive;

    const { data: updated, error: updateError } = await admin
      .from("profiles")
      .update(patch as never)
      .eq("id", targetUserId)
      .select("*")
      .single();

    if (updateError || !updated) {
      throw new AppError(
        500,
        `Failed to update user: ${updateError?.message ?? "Unknown error"}`
      );
    }

    await recordAuditEvent({
      actorId: ctx.userId,
      actorEmail: ctx.email,
      action: "admin.user_update",
      resourceType: "profile",
      resourceId: targetUserId,
      status: "success",
      ipAddress: auditCtx.ipAddress,
      userAgent: auditCtx.userAgent,
      metadata: {
        target_email: prev.email,
        previous_role: prev.role,
        new_role: (updated as UserProfile).role,
        previous_is_active: prev.is_active,
        new_is_active: (updated as UserProfile).is_active,
      },
    });

    return jsonNoStore({ user: updated });
  } catch (err) {
    return handleApiError(err);
  }
}
