import { redirect } from "next/navigation";
import { DocumentsWorkspace } from "@/components/documents/DocumentsWorkspace";
import { getOptionalAuthenticatedContext } from "@/lib/security/session.server";

export const dynamic = "force-dynamic";

export default async function DashboardPage() {
  const ctx = await getOptionalAuthenticatedContext();
  if (!ctx) redirect("/login");

  return (
    <DocumentsWorkspace
      profile={ctx.profile}
      initialScope="all"
      title="Security Vault Dashboard"
      subtitle="Manage encrypted documents, review shared permissions, and monitor access posture."
      showStats
      allowScopeSwitch
    />
  );
}
