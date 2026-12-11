import "server-only";
import { AppError } from "@/lib/http";
import { recordAuditEvent } from "@/lib/security/audit.server";
import type { AuthGateway } from "@/lib/security/auth-service";
import { createSupabaseAdminClient } from "@/lib/supabase/admin";
import { createSupabaseServerClient } from "@/lib/supabase/server";
import type { UserProfile } from "@/lib/types";

export class SupabaseAuthGateway implements AuthGateway {
  async signUp(input: {
    email: string;
    password: string;
    fullName: string;
  }) {
    const supabase = await createSupabaseServerClient();
    const { data, error } = await supabase.auth.signUp({
      email: input.email,
      password: input.password,
      options: {
        data: {
          full_name: input.fullName,
        },
      },
    });

    if (error) {
      return {
        user: null,
        hasSession: false,
        error: {
          message: error.message,
          status: error.status,
          code: error.code,
        },
      };
    }

    return {
      user: data.user
        ? { id: data.user.id, email: data.user.email ?? input.email }
        : null,
      hasSession: Boolean(data.session),
      error: null,
    };
  }

  async signInWithPassword(input: { email: string; password: string }) {
    const supabase = await createSupabaseServerClient();
    const { data, error } = await supabase.auth.signInWithPassword({
      email: input.email,
      password: input.password,
    });

    if (error) {
      return {
        user: null,
        error: {
          message: error.message,
          status: error.status,
          code: error.code,
        },
      };
    }

    return {
      user: data.user
        ? { id: data.user.id, email: data.user.email ?? input.email }
        : null,
      error: null,
    };
  }

  async signOut() {
    const supabase = await createSupabaseServerClient();
    await supabase.auth.signOut();
  }

  async getProfileById(userId: string): Promise<UserProfile | null> {
    const admin = createSupabaseAdminClient();
    const { data, error } = await admin
      .from("profiles")
      .select("*")
      .eq("id", userId)
      .maybeSingle();

    if (error) {
      throw new AppError(500, `Failed to load user profile: ${error.message}`);
    }
    return (data as UserProfile | null) ?? null;
  }

  async ensureOwnerProfile(input: {
    id: string;
    email: string;
    fullName: string;
  }): Promise<UserProfile> {
    const admin = createSupabaseAdminClient();
    const { data, error } = await admin
      .from("profiles")
      .upsert(
        {
          id: input.id,
          email: input.email.toLowerCase(),
          full_name: input.fullName.slice(0, 120),
          role: "owner", // Forced default role
          is_active: true,
        } as never,
        { onConflict: "id" }
      )
      .select("*")
      .single();

    if (error || !data) {
      throw new AppError(
        500,
        `Failed to provision user profile: ${error?.message ?? "Unknown error"}`
      );
    }

    return data as UserProfile;
  }

  async audit(event: Parameters<AuthGateway["audit"]>[0]) {
    return recordAuditEvent(event);
  }
}

export function getAuthGateway(): AuthGateway {
  return new SupabaseAuthGateway();
}
