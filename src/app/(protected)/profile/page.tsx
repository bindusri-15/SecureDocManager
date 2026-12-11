import { redirect } from "next/navigation";
import { ProfileClient } from "@/components/profile/ProfileClient";
import { getOptionalAuthenticatedContext } from "@/lib/security/session.server";

export const dynamic = "force-dynamic";

export default async function ProfilePage() {
  const ctx = await getOptionalAuthenticatedContext();
  if (!ctx) redirect("/login");

  return <ProfileClient initialProfile={ctx.profile} />;
}
