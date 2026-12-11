import "server-only";
import { createClient } from "@supabase/supabase-js";
import { getServerEnv } from "@/lib/env.server";

let adminClient: ReturnType<typeof createClient> | null = null;

/**
 * Strictly server-only Supabase client using SUPABASE_SERVICE_ROLE_KEY.
 * Never import this module from client components or pages.
 * Always enforce server-side authorization checks before using this client.
 */
export function createSupabaseAdminClient() {
  if (adminClient) return adminClient;
  const { NEXT_PUBLIC_SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY } =
    getServerEnv();
  adminClient = createClient(
    NEXT_PUBLIC_SUPABASE_URL,
    SUPABASE_SERVICE_ROLE_KEY,
    {
      auth: {
        autoRefreshToken: false,
        persistSession: false,
      },
    }
  );
  return adminClient;
}
