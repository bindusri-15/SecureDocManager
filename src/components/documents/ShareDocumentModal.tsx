"use client";

import { useCallback, useEffect, useState } from "react";
import { AlertCircle, ShieldCheck, Trash2, UserPlus, X } from "lucide-react";
import type { DocumentShareRecord, DocumentWithAccess } from "@/lib/types";

interface ShareableUser {
  id: string;
  full_name: string;
  email: string;
  role: string;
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
      ? { recipientUserId: selectedUserId, permission: "viewer" }
      : manualEmail.trim()
      ? { recipientEmail: manualEmail.trim(), permission: "viewer" }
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
        setError(json.error ?? "Failed to grant access.");
        return;
      }

      setSelectedUserId("");
      setManualEmail("");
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
      <div className="w-full max-w-lg rounded-2xl bg-white border border-slate-200 shadow-2xl overflow-hidden">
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

        <div className="p-6 space-y-5">
          <div className="flex items-center gap-2 rounded-xl bg-indigo-50 border border-indigo-100 px-3.5 py-2.5 text-xs text-indigo-800">
            <ShieldCheck className="h-4 w-4 shrink-0 text-indigo-600" />
            <span>
              Revoking access takes effect immediately on every preview,
              metadata fetch, and download request.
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
              Grant Viewer Access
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

            <button
              type="submit"
              disabled={saving}
              className="inline-flex items-center gap-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 disabled:opacity-60 px-4 py-2 text-sm font-semibold text-white transition"
            >
              <UserPlus className="h-4 w-4" />
              {saving ? "Updating..." : "Grant Viewer Access"}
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
                    className="flex items-center justify-between gap-3 px-4 py-3 bg-white"
                  >
                    <div className="min-w-0">
                      <p className="text-sm font-medium text-slate-900 truncate">
                        {share.recipient?.full_name ?? "User"}
                      </p>
                      <p className="text-xs text-slate-500 truncate">
                        {share.recipient?.email ?? share.shared_with_user_id} •{" "}
                        <span className="uppercase font-semibold">
                          {share.permission}
                        </span>
                      </p>
                    </div>
                    <button
                      type="button"
                      disabled={saving}
                      onClick={() => handleRevoke(share.shared_with_user_id)}
                      className="inline-flex items-center gap-1 rounded-lg border border-rose-200 bg-rose-50 hover:bg-rose-100 px-2.5 py-1.5 text-xs font-semibold text-rose-700 transition"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                      Revoke
                    </button>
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
