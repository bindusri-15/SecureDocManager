import { z } from "zod";
import { handleApiError, jsonNoStore } from "@/lib/http";
import { extractRequestAuditContext } from "@/lib/security/audit";
import { recordAuditEvent } from "@/lib/security/audit.server";
import { requireAuthenticatedContext } from "@/lib/security/session.server";

const authAuditSchema = z.object({
  event: z.enum(["auth.login", "auth.register", "auth.login_failed"]),
  email: z.string().trim().email().max(200).optional(),
});

export async function POST(request: Request) {
  try {
    const body = authAuditSchema.parse(await request.json());
    const auditCtx = extractRequestAuditContext(request);

    if (body.event === "auth.login_failed") {
      await recordAuditEvent({
        actorId: null,
        actorEmail: body.email?.toLowerCase() ?? null,
        action: "auth.login_failed",
        resourceType: "session",
        resourceId: null,
        status: "denied",
        ipAddress: auditCtx.ipAddress,
        userAgent: auditCtx.userAgent,
        metadata: { reason: "invalid_credentials" },
      });
      return jsonNoStore({ ok: true });
    }

    const ctx = await requireAuthenticatedContext();
    await recordAuditEvent({
      actorId: ctx.userId,
      actorEmail: ctx.email,
      action: body.event,
      resourceType: "session",
      resourceId: ctx.userId,
      status: "success",
      ipAddress: auditCtx.ipAddress,
      userAgent: auditCtx.userAgent,
      metadata: { role: ctx.profile.role },
    });

    return jsonNoStore({ ok: true });
  } catch (err) {
    return handleApiError(err);
  }
}
