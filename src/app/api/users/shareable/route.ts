import { AppError, handleApiError, jsonNoStore } from "@/lib/http";
import { requireAuthenticatedContext } from "@/lib/security/session.server";
import { createSupabaseAdminClient } from "@/lib/supabase/admin";

export async function GET() {
  try {
    const ctx = await requireAuthenticatedContext();
    const admin = createSupabaseAdminClient();

    const { data, error } = await admin
      .from("profiles")
      .select("id, full_name, email, role")
      .eq("is_active", true)
      .neq("id", ctx.userId)
      .order("full_name", { ascending: true })
      .limit(200);

    if (error) {
      throw new AppError(500, `Failed to load users: ${error.message}`);
    }

    return jsonNoStore({ users: data ?? [] });
  } catch (err) {
    return handleApiError(err);
  }
}
