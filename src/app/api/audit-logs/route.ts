import { AppError, handleApiError, jsonNoStore } from "@/lib/http";
import { requireAuthenticatedContext } from "@/lib/security/session.server";
import { createSupabaseAdminClient } from "@/lib/supabase/admin";
import { auditFilterSchema } from "@/lib/validation";

export async function GET(request: Request) {
  try {
    const ctx = await requireAuthenticatedContext();
    const { searchParams } = new URL(request.url);
    const filter = auditFilterSchema.parse({
      action: searchParams.get("action") ?? "",
      status: searchParams.get("status") ?? "all",
      limit: searchParams.get("limit") ?? 50,
      offset: searchParams.get("offset") ?? 0,
    });

    const admin = createSupabaseAdminClient();
    let query = admin
      .from("audit_logs")
      .select("*", { count: "exact" });

    // Only active admins can view all system audit logs; non-admins see their own logs
    if (ctx.profile.role !== "admin") {
      query = query.eq("actor_id", ctx.userId);
    }

    if (filter.action) {
      const safeAction = filter.action.replace(/[,()%*_\\]/g, "");
      if (safeAction) {
        query = query.ilike("action", `%${safeAction}%`);
      }
    }

    if (filter.status !== "all") {
      query = query.eq("status", filter.status);
    }

    const { data, error, count } = await query
      .order("seq_num", { ascending: false })
      .range(filter.offset, filter.offset + filter.limit - 1);

    if (error) {
      throw new AppError(500, `Failed to load audit logs: ${error.message}`);
    }

    return jsonNoStore({
      logs: data ?? [],
      total: count ?? 0,
      scope: ctx.profile.role === "admin" ? "all" : "self",
    });
  } catch (err) {
    return handleApiError(err);
  }
}
