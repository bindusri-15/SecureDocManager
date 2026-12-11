import { redirect } from "next/navigation";
import { AuditLogsClient } from "@/components/audit/AuditLogsClient";
import { getOptionalAuthenticatedContext } from "@/lib/security/session.server";

export const dynamic = "force-dynamic";

export default async function AuditLogsPage() {
  const ctx = await getOptionalAuthenticatedContext();
  if (!ctx) redirect("/login");

  return <AuditLogsClient role={ctx.profile.role} />;
}
