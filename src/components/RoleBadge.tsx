import type { AuditStatus, UserRole } from "@/lib/types";

export function RoleBadge({ role }: { role: UserRole }) {
  const styles: Record<UserRole, string> = {
    admin: "bg-indigo-100 text-indigo-800 border-indigo-200",
    owner: "bg-emerald-100 text-emerald-800 border-emerald-200",
    viewer: "bg-amber-100 text-amber-800 border-amber-200",
  };
  const labels: Record<UserRole, string> = {
    admin: "Admin",
    owner: "Owner",
    viewer: "Viewer",
  };

  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold border ${styles[role]}`}
    >
      {labels[role]}
    </span>
  );
}

export function AuditStatusBadge({ status }: { status: AuditStatus }) {
  const styles: Record<AuditStatus, string> = {
    success: "bg-emerald-50 text-emerald-700 border-emerald-200",
    denied: "bg-rose-50 text-rose-700 border-rose-200",
    error: "bg-amber-50 text-amber-700 border-amber-200",
  };
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded-full text-xs font-medium border capitalize ${styles[status]}`}
    >
      {status}
    </span>
  );
}
