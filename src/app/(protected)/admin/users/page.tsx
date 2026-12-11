import { redirect } from "next/navigation";
import { ShieldAlert } from "lucide-react";
import { UserManagementClient } from "@/components/admin/UserManagementClient";
import { getOptionalAuthenticatedContext } from "@/lib/security/session.server";

export const dynamic = "force-dynamic";

export default async function AdminUsersPage() {
  const ctx = await getOptionalAuthenticatedContext();
  if (!ctx) redirect("/login");

  if (ctx.profile.role !== "admin") {
    return (
      <div className="max-w-lg mx-auto my-12 rounded-2xl border border-rose-200 bg-white p-8 text-center shadow-xs">
        <div className="mx-auto h-12 w-12 rounded-xl bg-rose-50 text-rose-600 flex items-center justify-center mb-4">
          <ShieldAlert className="h-6 w-6" />
        </div>
        <h1 className="text-xl font-bold text-slate-900">
          Administrator Access Required
        </h1>
        <p className="mt-2 text-sm text-slate-600">
          Only active administrators can manage user roles and account status.
        </p>
      </div>
    );
  }

  return <UserManagementClient currentUserId={ctx.userId} />;
}
