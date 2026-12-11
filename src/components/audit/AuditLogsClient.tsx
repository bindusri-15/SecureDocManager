"use client";

import { Fragment, useCallback, useEffect, useState } from "react";
import {
  AlertCircle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  History,
  Search,
  ShieldCheck,
  ShieldX,
} from "lucide-react";
import { AuditStatusBadge } from "@/components/RoleBadge";
import { formatDateTime } from "@/lib/format";
import type {
  AuditChainVerification,
  AuditLogRecord,
  UserRole,
} from "@/lib/types";

export function AuditLogsClient({ role }: { role: UserRole }) {
  const [logs, setLogs] = useState<AuditLogRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [scope, setScope] = useState<"all" | "self">("self");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [actionFilter, setActionFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("all");
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const [verifying, setVerifying] = useState(false);
  const [verification, setVerification] =
    useState<AuditChainVerification | null>(null);

  const loadLogs = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams();
      if (actionFilter.trim()) params.set("action", actionFilter.trim());
      params.set("status", statusFilter);
      params.set("limit", "100");

      const res = await fetch(`/api/audit-logs?${params.toString()}`, {
        cache: "no-store",
      });
      const json = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(json.error ?? "Failed to load audit logs.");
        return;
      }
      setLogs(json.logs ?? []);
      setTotal(json.total ?? 0);
      setScope(json.scope ?? "self");
    } catch {
      setError("Network error while loading audit logs.");
    } finally {
      setLoading(false);
    }
  }, [actionFilter, statusFilter]);

  useEffect(() => {
    const timer = setTimeout(() => {
      loadLogs();
    }, 150);
    return () => clearTimeout(timer);
  }, [loadLogs]);

  async function handleVerifyChain() {
    setVerifying(true);
    setError(null);
    try {
      const res = await fetch("/api/audit-logs/verify", {
        cache: "no-store",
      });
      const json = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(json.error ?? "Failed to verify audit log integrity.");
        return;
      }
      setVerification(json.verification);
      await loadLogs();
    } finally {
      setVerifying(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 tracking-tight">
            Tamper-Evident Audit Logs
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            {scope === "all"
              ? "Viewing all system security events across every user (Admin scope)."
              : "Viewing security events initiated by your account."}
          </p>
        </div>

        {role === "admin" && (
          <button
            type="button"
            disabled={verifying}
            onClick={handleVerifyChain}
            className="inline-flex items-center justify-center gap-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-60 px-4 py-2.5 text-sm font-semibold text-white shadow-sm transition shrink-0"
          >
            <ShieldCheck className="h-4 w-4" />
            {verifying ? "Verifying SHA-256 Chain..." : "Verify Hash Chain Integrity"}
          </button>
        )}
      </div>

      {verification && (
        <div
          className={`rounded-2xl border p-4 flex items-start gap-3 ${
            verification.is_valid
              ? "bg-emerald-50 border-emerald-200 text-emerald-900"
              : "bg-rose-50 border-rose-200 text-rose-900"
          }`}
        >
          {verification.is_valid ? (
            <CheckCircle2 className="h-5 w-5 text-emerald-600 mt-0.5 shrink-0" />
          ) : (
            <ShieldX className="h-5 w-5 text-rose-600 mt-0.5 shrink-0" />
          )}
          <div className="text-sm">
            <p className="font-semibold">
              {verification.is_valid
                ? "Audit Log Hash Chain Verified Intact"
                : "Audit Log Integrity Check Failed!"}
            </p>
            <p className="mt-0.5 text-xs opacity-90">
              Checked {verification.checked_rows} of {verification.total_rows}{" "}
              entries.
              {verification.failure_reason
                ? ` Failure at seq #${verification.first_broken_seq}: ${verification.failure_reason}`
                : " Every row hash and prev_hash link matches its cryptographic SHA-256 chain."}
            </p>
          </div>
        </div>
      )}

      <div className="rounded-2xl bg-white border border-slate-200 p-4 shadow-xs flex flex-col sm:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-400" />
          <input
            type="search"
            value={actionFilter}
            onChange={(e) => setActionFilter(e.target.value)}
            placeholder="Filter by action (e.g., document.upload, share_revoke, denied)..."
            className="w-full rounded-xl border border-slate-300 pl-10 pr-3.5 py-2 text-sm text-slate-900 focus:border-indigo-500 focus:outline-none"
          />
        </div>

        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          aria-label="Filter by audit status"
          className="rounded-xl border border-slate-300 px-3 py-2 text-sm text-slate-700 bg-white focus:border-indigo-500 focus:outline-none"
        >
          <option value="all">All Statuses</option>
          <option value="success">Success</option>
          <option value="denied">Denied</option>
          <option value="error">Error</option>
        </select>

        <div className="inline-flex items-center gap-1.5 text-xs text-slate-500 px-2">
          <History className="h-4 w-4" />
          <span>{total} events</span>
        </div>
      </div>

      {error && (
        <div className="flex items-start gap-2.5 rounded-xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-800">
          <AlertCircle className="h-4 w-4 mt-0.5 shrink-0 text-rose-600" />
          <span>{error}</span>
        </div>
      )}

      {loading ? (
        <div className="rounded-2xl bg-white border border-slate-200 p-10 text-center text-sm text-slate-500">
          Loading append-only audit trail...
        </div>
      ) : logs.length === 0 ? (
        <div className="rounded-2xl bg-white border border-slate-200 p-10 text-center text-sm text-slate-500">
          No audit events match your filter.
        </div>
      ) : (
        <div className="rounded-2xl bg-white border border-slate-200 shadow-xs overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-50 border-b border-slate-200 text-xs uppercase text-slate-500">
                <tr>
                  <th className="px-4 py-3 font-semibold">Seq</th>
                  <th className="px-4 py-3 font-semibold">Timestamp</th>
                  <th className="px-4 py-3 font-semibold">Actor</th>
                  <th className="px-4 py-3 font-semibold">Action</th>
                  <th className="px-4 py-3 font-semibold">Resource</th>
                  <th className="px-4 py-3 font-semibold">Status</th>
                  <th className="px-4 py-3 font-semibold text-right">Hash</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {logs.map((log) => {
                  const isExpanded = expandedId === log.id;
                  return (
                    <Fragment key={log.id}>
                      <tr
                        className="hover:bg-slate-50/70 cursor-pointer"
                        onClick={() =>
                          setExpandedId(isExpanded ? null : log.id)
                        }
                      >
                        <td className="px-4 py-3 font-mono text-xs text-slate-600">
                          #{log.seq_num}
                        </td>
                        <td className="px-4 py-3 text-xs text-slate-600 whitespace-nowrap">
                          {formatDateTime(log.created_at)}
                        </td>
                        <td className="px-4 py-3 text-xs text-slate-800">
                          {log.actor_email ?? "Anonymous"}
                        </td>
                        <td className="px-4 py-3 font-mono text-xs font-semibold text-slate-900">
                          {log.action}
                        </td>
                        <td className="px-4 py-3 text-xs text-slate-600">
                          {log.resource_type}
                          {log.resource_id
                            ? ` (${log.resource_id.slice(0, 8)}…)`
                            : ""}
                        </td>
                        <td className="px-4 py-3">
                          <AuditStatusBadge status={log.status} />
                        </td>
                        <td className="px-4 py-3 text-right font-mono text-xs text-slate-500">
                          <span className="inline-flex items-center gap-1">
                            {log.row_hash.slice(0, 10)}…
                            {isExpanded ? (
                              <ChevronUp className="h-3.5 w-3.5" />
                            ) : (
                              <ChevronDown className="h-3.5 w-3.5" />
                            )}
                          </span>
                        </td>
                      </tr>
                      {isExpanded && (
                        <tr key={`${log.id}-details`} className="bg-slate-50">
                          <td colSpan={7} className="px-4 py-3 text-xs">
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 font-mono text-slate-700">
                              <div>
                                <p className="font-sans font-semibold text-slate-500 mb-1">
                                  Cryptographic Chain (G5)
                                </p>
                                <p className="break-all">
                                  <span className="text-slate-500">prev_hash: </span>
                                  {log.prev_hash}
                                </p>
                                <p className="break-all mt-1">
                                  <span className="text-slate-500">row_hash: </span>
                                  {log.row_hash}
                                </p>
                              </div>
                              <div>
                                <p className="font-sans font-semibold text-slate-500 mb-1">
                                  Context &amp; Metadata
                                </p>
                                <p>
                                  <span className="text-slate-500">IP: </span>
                                  {log.ip_address ?? "n/a"}
                                </p>
                                <pre className="mt-1 rounded-lg bg-white border border-slate-200 p-2 overflow-x-auto">
                                  {JSON.stringify(log.metadata ?? {}, null, 2)}
                                </pre>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
