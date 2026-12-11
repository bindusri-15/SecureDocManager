import { redirect } from "next/navigation";
import { DocumentsWorkspace } from "@/components/documents/DocumentsWorkspace";
import { getOptionalAuthenticatedContext } from "@/lib/security/session.server";

export const dynamic = "force-dynamic";

export default async function SharedDocumentsPage() {
  const ctx = await getOptionalAuthenticatedContext();
  if (!ctx) redirect("/login");

  return (
    <DocumentsWorkspace
      profile={ctx.profile}
      initialScope="shared"
      title="Shared With Me"
      subtitle="Documents explicitly shared with your account. Permissions are checked live on every preview and download."
    />
  );
}
