import "server-only";
import { AppError } from "@/lib/http";
import { createSupabaseServerClient } from "@/lib/supabase/server";
import { createSupabaseAdminClient } from "@/lib/supabase/admin";
import { assertActiveProfile } from "@/lib/security/authz";
import type { UserProfile } from "@/lib/types";

export interface AuthenticatedContext {
  userId: string;
  email: string;
  profile: UserProfile;
}

/**
 * Verifies the user's JWT with Supabase Auth server (never trusting client headers
 * or unverified session cookies) and loads their live profile from PostgreSQL (G1, G2).
 */
export async function requireAuthenticatedContext(): Promise<AuthenticatedContext> {
  const supabase = await createSupabaseServerClient();
  const {
    data: { user },
    error,
  } = await supabase.auth.getUser();

  if (error || !user) {
    throw new AppError(401, "Authentication required", "UNAUTHENTICATED");
  }

  const admin = createSupabaseAdminClient();
  const { data: profile, error: profileError } = await admin
    .from("profiles")
    .select("*")
    .eq("id", user.id)
    .single();

  if (profileError || !profile) {
    throw new AppError(403, "User profile not found", "PROFILE_MISSING");
  }

  const typedProfile = profile as UserProfile;
  assertActiveProfile(typedProfile);

  return {
    userId: user.id,
    email: typedProfile.email,
    profile: typedProfile,
  };
}

/**
 * Non-throwing helper for Server Components / layouts.
 */
export async function getOptionalAuthenticatedContext(): Promise<AuthenticatedContext | null> {
  try {
    return await requireAuthenticatedContext();
  } catch {
    return null;
  }
}
