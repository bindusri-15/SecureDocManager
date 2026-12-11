import { redirect } from "next/navigation";
import { AppShell } from "@/components/AppShell";
import { SuspendedAccountCard } from "@/components/SuspendedAccountCard";
import { createSupabaseAdminClient } from "@/lib/supabase/admin";
import { createSupabaseServerClient } from "@/lib/supabase/server";
import type { UserProfile } from "@/lib/types";

export const dynamic = "force-dynamic";

export default async function ProtectedLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  const supabase = await createSupabaseServerClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();

  if (!user) {
    redirect("/login");
  }

  const admin = createSupabaseAdminClient();
  const { data: profile } = await admin
    .from("profiles")
    .select("*")
    .eq("id", user.id)
    .maybeSingle();

  const typedProfile = profile as UserProfile | null;

  if (!typedProfile || !typedProfile.is_active) {
    return <SuspendedAccountCard email={user.email ?? undefined} />;
  }

  return <AppShell profile={typedProfile}>{children}</AppShell>;
}
