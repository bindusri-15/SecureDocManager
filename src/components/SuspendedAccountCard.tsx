"use client";

import { useRouter } from "next/navigation";
import { LogOut, ShieldAlert } from "lucide-react";

export function SuspendedAccountCard({ email }: { email?: string }) {
  const router = useRouter();

  async function handleSignOut() {
    await fetch("/api/auth/logout", { method: "POST" });
    router.push("/login");
    router.refresh();
  }

  return (
    <div className="min-h-screen bg-slate-950 flex items-center justify-center p-4">
      <div className="max-w-md w-full rounded-2xl border border-rose-500/30 bg-slate-900 p-6 sm:p-8 text-center">
        <div className="mx-auto h-12 w-12 rounded-xl bg-rose-500/15 text-rose-400 flex items-center justify-center mb-4">
          <ShieldAlert className="h-6 w-6" />
        </div>
        <h1 className="text-xl font-bold text-white">Account Suspended</h1>
        <p className="mt-2 text-sm text-slate-300">
          Access for <span className="font-medium text-white">{email}</span> has
          been deactivated by an administrator.
        </p>
        <button
          type="button"
          onClick={handleSignOut}
          className="mt-6 w-full inline-flex items-center justify-center gap-2 rounded-xl bg-rose-600 hover:bg-rose-500 px-4 py-2.5 text-sm font-semibold text-white transition"
        >
          <LogOut className="h-4 w-4" />
          Sign Out
        </button>
      </div>
    </div>
  );
}
