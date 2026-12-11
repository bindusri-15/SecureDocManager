import Link from "next/link";
import { redirect } from "next/navigation";
import {
  FileLock2,
  ShieldCheck,
  History,
  UserCheck,
  ArrowRight,
  Lock,
} from "lucide-react";
import { getOptionalAuthenticatedContext } from "@/lib/security/session.server";

export default async function HomePage() {
  const ctx = await getOptionalAuthenticatedContext();
  if (ctx) {
    redirect("/dashboard");
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      <header className="border-b border-slate-800/80 bg-slate-950/90 backdrop-blur">
        <div className="mx-auto max-w-6xl px-4 sm:px-6 h-16 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="h-9 w-9 rounded-lg bg-indigo-600 flex items-center justify-center shadow-lg shadow-indigo-600/30">
              <ShieldCheck className="h-5 w-5 text-white" />
            </div>
            <div>
              <span className="font-semibold tracking-tight text-white">
                SecureDocManager
              </span>
              <span className="hidden sm:inline-block ml-2 text-xs px-2 py-0.5 rounded-full bg-indigo-500/15 text-indigo-300 border border-indigo-500/30">
                Zero-Trust Vault
              </span>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <Link
              href="/login"
              className="px-4 py-2 text-sm font-medium text-slate-200 hover:text-white transition"
            >
              Sign in
            </Link>
            <Link
              href="/register"
              className="px-4 py-2 text-sm font-medium rounded-lg bg-indigo-600 hover:bg-indigo-500 text-white transition shadow-sm"
            >
              Create Account
            </Link>
          </div>
        </div>
      </header>

      <main className="flex-1 mx-auto max-w-6xl w-full px-4 sm:px-6 py-16 sm:py-24 flex flex-col justify-center">
        <div className="max-w-3xl">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-emerald-500/10 border border-emerald-500/25 text-emerald-300 text-xs font-medium mb-6">
            <Lock className="h-3.5 w-3.5" />
            Server-Enforced RBAC • Private Storage • Hash-Chained Audit Trail
          </div>

          <h1 className="text-4xl sm:text-5xl font-bold tracking-tight text-white leading-tight">
            Secure Document Management built for strict access governance.
          </h1>
          <p className="mt-5 text-lg text-slate-300 leading-relaxed">
            Store confidential files in private storage, share with granular
            viewer permissions, revoke access instantaneously, and verify every
            action through an append-only cryptographic audit log.
          </p>

          <div className="mt-8 flex flex-wrap gap-4">
            <Link
              href="/register"
              className="inline-flex items-center gap-2 px-6 py-3 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white font-medium transition shadow-lg shadow-indigo-600/25"
            >
              Get Started
              <ArrowRight className="h-4 w-4" />
            </Link>
            <Link
              href="/login"
              className="inline-flex items-center gap-2 px-6 py-3 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-100 font-medium transition"
            >
              Sign in to Vault
            </Link>
          </div>
        </div>

        <div className="mt-16 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
          {[
            {
              icon: ShieldCheck,
              code: "G1",
              title: "Server-Side AuthZ",
              desc: "Every document operation is verified against live PostgreSQL state and Row-Level Security.",
            },
            {
              icon: FileLock2,
              code: "G2",
              title: "Instant Revocation",
              desc: "Revoked users lose view and download access immediately with zero signed-URL grace window.",
            },
            {
              icon: UserCheck,
              code: "G4",
              title: "Owner & Admin Control",
              desc: "Only document owners or authorized administrators can share, revoke, or delete files.",
            },
            {
              icon: History,
              code: "G5",
              title: "Tamper-Evident Logs",
              desc: "Append-only PostgreSQL audit logs linked with SHA-256 hashes and live chain verification.",
            },
          ].map((item) => (
            <div
              key={item.code}
              className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5"
            >
              <div className="flex items-center justify-between mb-3">
                <div className="h-9 w-9 rounded-lg bg-indigo-500/15 text-indigo-400 flex items-center justify-center">
                  <item.icon className="h-5 w-5" />
                </div>
                <span className="text-xs font-mono font-semibold text-slate-400">
                  {item.code}
                </span>
              </div>
              <h2 className="font-semibold text-white">{item.title}</h2>
              <p className="mt-1.5 text-sm text-slate-400 leading-relaxed">
                {item.desc}
              </p>
            </div>
          ))}
        </div>
      </main>
    </div>
  );
}
