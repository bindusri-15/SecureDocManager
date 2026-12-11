"use client";

import { useCallback, useEffect, useState } from "react";
import {
  AlertCircle,
  Download,
  Eye,
  ShieldCheck,
  Trash2,
  UserPlus,
  X,
} from "lucide-react";
import type { DocumentShareRecord, DocumentWithAccess } from "@/lib/types";

interface ShareableUser {
  id: string;
  full_name: string;
  email: string;
  role: string;
}

function PermissionToggle({
  label,
  icon: Icon,
  value,
  disabled,
  onChange,
}: {
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  value: boolean;
  disabled?: boolean;
  onChange: (next: boolean) => void;
}) {
  return (
    <div className="flex items-center justify-between gap-3 rounded-xl border border-slate-200 bg-slate-50 px-3 py-2">
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700">
        <Icon className="h-3.5 w-3.5 text-slate-500" />
        {label}
      </span>
      <div className="inline-flex rounded-lg border border-slate-200 bg-white p-0.5">
        <button
          type="button"
          disabled={disabled}
          onClick={() => onChange(false)}
          className={`px-2.5 py-1 rounded-md text-xs font-semibold transition ${
            !value
              ? "bg-rose-600 text-white"
              : "text-slate-600 hover:text-slate-900"
          }`}
        >
          Deny
        </button>
        <button
          type="button"
          disabled={disabled}
          onClick={() => onChange(true)}
          className={`px-2.5 py-1 rounded-md text-xs font-semibold transition ${
            value
              ? "bg-emerald-600 text-white"
              : "text-slate-600 hover:text-slate-900"
          }`}
        >
          Allow
        </button>
      </div>
    </div>
  );
}

export function ShareDocumentModal({
  document,
  onClose,
  onChanged,
}: {
  document: DocumentWithAccess | null;
  onClose: () => void;
  onChanged: () => void;
}) {
  const [shares, setShares] = useState<DocumentShareRecord[]>([]);
  const [users, setUsers] = useState<ShareableUser[]>([]);
  const [selectedUserId, setSelectedUserId] = useState("");
  const [manualEmail, setManualEmail] = useState("");

  // Default security rule: BOTH View and Download MUST default to DENIED (false)
  const [canView, setCanView] = useState(false);
  const [canDownload, setCanDownload] = useState(false);

  const [loading, setLoading] = useState(Boolean(document));
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async (docId: string) => {
    try {
      const [sharesRes, usersRes] = await Promise.all([
        fetch(`/api/documents/${docId}/shares`, { cache: "no-store" }),
        fetch("/api/users/shareable", { cache: "no-store" }),
      ]);

      const sharesJson = await sharesRes.json().catch(() => ({}));
      const usersJson = await usersRes.json().catch(() => ({}));

      if (!sharesRes.ok) {
        setError(sharesJson.error ?? "Failed to load share permissions.");
        return;
      }

      setShares(sharesJson.shares ?? []);
      setUsers(usersJson.users ?? []);
    } catch {
      setError("Network error loading permissions.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!document) return;
    let active = true;
    const docId = document.id;
    Promise.all([
      fetch(`/api/documents/${docId}/shares`, { cache: "no-store" }),
      fetch("/api/users/shareable", { cache: "no-store" }),
    ])
      .then(async ([sharesRes, usersRes]) => {
        const sharesJson = await sharesRes.json().catch(() => ({}));
        const usersJson = await usersRes.json().catch(() => ({}));
        if (!active) return;
        if (!sharesRes.ok) {
          setError(sharesJson.error ?? "Failed to load share permissions.");
          return;
        }
        setShares(sharesJson.shares ?? []);
        setUsers(usersJson.users ?? []);
      })
      .catch(() => {
        if (active) setError("Network error loading permissions.");
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, [document]);

  if (!document) return null;

  async function handleGrant(e: React.FormEvent) {
    e.preventDefault();
    if (!document) return;
    setError(null);

    const payload = selectedUserId
      ? {
          recipientUserId: selectedUserId,
          permission: "viewer",
          canView,
          canDownload,
        }
      : manualEmail.trim()
      ? {
          recipientEmail: manualEmail.trim(),
          permission: "viewer",
          canView,
          canDownload,
        }
      : null;

    if (!payload) {
      setError("Select a user or enter a recipient email.");
      return;
    }

    setSaving(true);
    try {
      const res = await fetch(`/api/documents/${document.id}/shares`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const json = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(json.error ?? "Failed to save share permissions.");
        return;
      }

      setSelectedUserId("");
      setManualEmail("");
      setCanView(false);
      setCanDownload(false);
      await loadData(document.id);
      onChanged();
    } finally {
      setSaving(false);
    }
  }

  async function handleUpdatePermissions(
    userId: string,
    nextCanView: boolean,
    nextCanDownload: boolean
  ) {
    if (!document) return;
    setError(null);
    setSaving(true);
    try {
      const res = await fetch(`/api/documents/${document.id}/shares`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          userId,
          canView: nextCanView,
          canDownload: nextCanDownload,
        }),
      });
      const json = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(json.error ?? "Failed to update permissions.");
        return;
      }
      await loadData(document.id);
      onChanged();
    } finally {
      setSaving(false);
    }
  }

  async function handleRevoke(userId: string) {
    if (!document) return;
    setError(null);
    setSaving(true);
    try {
      const res = await fetch(
        `/api/documents/${document.id}/shares?userId=${encodeURIComponent(userId)}`,
        { method: "DELETE" }
      );
      const json = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(json.error ?? "Failed to revoke access.");
        return;
      }
      await loadData(document.id);
      onChanged();
    } finally {
      setSaving(false);
    }
  }

  const sharedUserIds = new Set(shares.map((s) => s.shared_with_user_id));
  const availableUsers = users.filter(
    (u) => u.id !== document.owner_id && !sharedUserIds.has(u.id)
  );

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/60 backdrop-blur-xs">
      <div className="w-full max-w-xl max-h-[90vh] flex flex-col rounded-2xl bg-white border border-slate-200 shadow-2xl overflow-hidden">
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200">
          <div className="min-w-0">
            <h2 className="text-lg font-semibold text-slate-900">
              Manage Document Access
            </h2>
            <p className="text-xs text-slate-500 truncate">{document.title}</p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <div className="p-6 space-y-5 overflow-y-auto">
          <div className="flex items-center gap-2 rounded-xl bg-indigo-50 border border-indigo-100 px-3.5 py-2.5 text-xs text-indigo-800">
            <ShieldCheck className="h-4 w-4 shrink-0 text-indigo-600" />
            <span>
              Permissions default to <strong>Denied</strong>. Changes and
              revocations take effect immediately on the server.
            </span>
          </div>

          {error && (
            <div className="flex items-start gap-2 rounded-xl bg-rose-50 border border-rose-200 p-3 text-sm text-rose-800">
              <AlertCircle className="h-4 w-4 mt-0.5 shrink-0 text-rose-600" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleGrant} className="space-y-3">
            <label className="block text-sm font-medium text-slate-700">
              Share With User &amp; Set Explicit Permissions
            </label>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <select
                value={selectedUserId}
                onChange={(e) => {
                  setSelectedUserId(e.target.value);
                  if (e.target.value) setManualEmail("");
                }}
                className="rounded-xl border border-slate-300 px-3 py-2 text-sm text-slate-900 bg-white focus:border-indigo-500 focus:outline-none"
              >
                <option value="">Select active user...</option>
                {availableUsers.map((u) => (
                  <option key={u.id} value={u.id}>
                    {u.full_name} ({u.email})
                  </option>
                ))}
              </select>

              <input
                type="email"
                value={manualEmail}
                onChange={(e) => {
                  setManualEmail(e.target.value);
                  if (e.target.value) setSelectedUserId("");
                }}
                placeholder="Or enter user email"
                className="rounded-xl border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-indigo-500 focus:outline-none"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <PermissionToggle
                label="View Permission"
                icon={Eye}
                value={canView}
                disabled={saving}
                onChange={(next) => {
                  setCanView(next);
                  if (!next) setCanDownload(false);
                }}
              />
              <PermissionToggle
                label="Download Permission"
                icon={Download}
                value={canDownload}
                disabled={saving}
                onChange={setCanDownload}
              />
            </div>

            {!canView && canDownload && (
              <p className="text-xs text-amber-700 bg-amber-50 border border-amber-200 rounded-lg px-3 py-2">
                Note: Download will remain blocked at the server while View
                Permission is Denied.
              </p>
            )}

            <button
              type="submit"
              disabled={saving}
              className="inline-flex items-center gap-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 disabled:opacity-60 px-4 py-2 text-sm font-semibold text-white transition"
            >
              <UserPlus className="h-4 w-4" />
              {saving ? "Saving..." : "Share With Selected Permissions"}
            </button>
          </form>

          <div>
            <h3 className="text-sm font-semibold text-slate-900 mb-2.5">
              Users With Access ({shares.length})
            </h3>
            {loading ? (
              <p className="text-sm text-slate-500">Loading share list...</p>
            ) : shares.length === 0 ? (
              <p className="text-sm text-slate-500 rounded-xl bg-slate-50 border border-slate-200 p-4 text-center">
                This document is private and not shared with any other users.
              </p>
            ) : (
              <ul className="divide-y divide-slate-200 rounded-xl border border-slate-200 overflow-hidden">
                {shares.map((share) => (
                  <li
                    key={share.id}
                    className="p-4 bg-white space-y-3"
                  >
                    <div className="flex items-center justify-between gap-3">
                      <div className="min-w-0">
                        <p className="text-sm font-medium text-slate-900 truncate">
                          {share.recipient?.full_name ?? "User"}
                        </p>
                        <p className="text-xs text-slate-500 truncate">
                          {share.recipient?.email ?? share.shared_with_user_id}
                        </p>
                      </div>
                      <button
                        type="button"
                        disabled={saving}
                        onClick={() => handleRevoke(share.shared_with_user_id)}
                        className="inline-flex items-center gap-1 rounded-lg border border-rose-200 bg-rose-50 hover:bg-rose-100 px-2.5 py-1.5 text-xs font-semibold text-rose-700 transition shrink-0"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                        Revoke
                      </button>
                    </div>

                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                      <PermissionToggle
                        label="View"
                        icon={Eye}
                        value={share.can_view}
                        disabled={saving}
                        onChange={(nextView) =>
                          handleUpdatePermissions(
                            share.shared_with_user_id,
                            nextView,
                            nextView ? share.can_download : false
                          )
                        }
                      />
                      <PermissionToggle
                        label="Download"
                        icon={Download}
                        value={share.can_download}
                        disabled={saving}
                        onChange={(nextDownload) =>
                          handleUpdatePermissions(
                            share.shared_with_user_id,
                            share.can_view,
                            nextDownload
                          )
                        }
                      />
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
