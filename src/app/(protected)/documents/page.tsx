import { redirect } from "next/navigation";
import { DocumentsWorkspace } from "@/components/documents/DocumentsWorkspace";
import { getOptionalAuthenticatedContext } from "@/lib/security/session.server";

export const dynamic = "force-dynamic";

export default async function MyDocumentsPage() {
  const ctx = await getOptionalAuthenticatedContext();
  if (!ctx) redirect("/login");

  return (
    <DocumentsWorkspace
      profile={ctx.profile}
      initialScope="owned"
      title="My Documents"
      subtitle="Documents owned by you. Only you or an authorized administrator can share, revoke, or delete them."
    />
  );
}
