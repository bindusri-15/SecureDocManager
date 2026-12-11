"use client";

import { useCallback, useEffect, useState } from "react";
import {
  AlertCircle,
  Download,
  Eye,
  FileText,
  FolderLock,
  LayoutGrid,
  List,
  Lock,
  Pencil,
  Plus,
  Search,
  Share2,
  ShieldCheck,
  Trash2,
  Users,
} from "lucide-react";
import { DocumentPreviewModal } from "@/components/documents/DocumentPreviewModal";
import { EditDocumentModal } from "@/components/documents/EditDocumentModal";
import { ShareDocumentModal } from "@/components/documents/ShareDocumentModal";
import { UploadDocumentModal } from "@/components/documents/UploadDocumentModal";
import { RoleBadge } from "@/components/RoleBadge";
import { formatBytes, formatDateTime, formatMimeLabel } from "@/lib/format";
import type { DocumentWithAccess, UserProfile } from "@/lib/types";

export function DocumentsWorkspace({
  profile,
  initialScope = "all",
  title,
  subtitle,
  showStats = false,
  allowScopeSwitch = false,
}: {
  profile: UserProfile;
  initialScope?: "all" | "owned" | "shared";
  title: string;
  subtitle: string;
  showStats?: boolean;
  allowScopeSwitch?: boolean;
}) {
  const [documents, setDocuments] = useState<DocumentWithAccess[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [scope, setScope] = useState<"all" | "owned" | "shared">(initialScope);
  const [query, setQuery] = useState("");
  const [mimeFilter, setMimeFilter] = useState("");
  const [tagFilter, setTagFilter] = useState("");
  const [viewMode, setViewMode] = useState<"grid" | "table">("grid");

  const [uploadOpen, setUploadOpen] = useState(false);
  const [previewDoc, setPreviewDoc] = useState<DocumentWithAccess | null>(null);
  const [shareDoc, setShareDoc] = useState<DocumentWithAccess | null>(null);
  const [editDoc, setEditDoc] = useState<DocumentWithAccess | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const canUpload = profile.role === "owner" || profile.role === "admin";

  const fetchDocuments = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams();
      params.set("scope", scope);
      if (query.trim()) params.set("q", query.trim());
      if (mimeFilter) params.set("mimeType", mimeFilter);
      if (tagFilter.trim()) params.set("tag", tagFilter.trim());

      const res = await fetch(`/api/documents?${params.toString()}`, {
        cache: "no-store",
      });
      const json = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(json.error ?? "Failed to load documents.");
        return;
      }
      setDocuments(json.documents ?? []);
      setTotal(json.total ?? 0);
    } catch {
      setError("Network error while loading documents.");
    } finally {
      setLoading(false);
    }
  }, [scope, query, mimeFilter, tagFilter]);

  useEffect(() => {
    const timer = setTimeout(() => {
      fetchDocuments();
    }, 150);
    return () => clearTimeout(timer);
  }, [fetchDocuments]);

  async function handleDelete(doc: DocumentWithAccess) {
    if (
      !window.confirm(
        `Permanently delete "${doc.title}"? This removes the file from private storage and revokes all shares.`
      )
    ) {
      return;
    }

    setDeletingId(doc.id);
    setError(null);
    try {
      const res = await fetch(`/api/documents/${doc.id}`, {
        method: "DELETE",
      });
      const json = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(json.error ?? "Failed to delete document.");
        return;
      }
      await fetchDocuments();
    } finally {
      setDeletingId(null);
    }
  }

  const ownedCount = documents.filter((d) => d.owner_id === profile.id).length;
  const sharedCount = documents.filter((d) => d.owner_id !== profile.id).length;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 tracking-tight">
            {title}
          </h1>
          <p className="mt-1 text-sm text-slate-600">{subtitle}</p>
        </div>

        {canUpload ? (
          <button
            type="button"
            onClick={() => setUploadOpen(true)}
            className="inline-flex items-center justify-center gap-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 px-4 py-2.5 text-sm font-semibold text-white shadow-sm transition shrink-0"
          >
            <Plus className="h-4 w-4" />
            Upload Document
          </button>
        ) : (
          <div className="inline-flex items-center gap-2 rounded-xl bg-amber-50 border border-amber-200 px-3.5 py-2 text-xs font-medium text-amber-800">
            <ShieldCheck className="h-4 w-4 shrink-0" />
            Viewer role: read &amp; download shared files only
          </div>
        )}
      </div>

      {showStats && (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="rounded-2xl bg-white border border-slate-200 p-5 shadow-xs">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-slate-500 uppercase tracking-wider">
                Accessible Docs
              </span>
              <FileText className="h-4 w-4 text-indigo-600" />
            </div>
            <p className="mt-2 text-2xl font-bold text-slate-900">{total}</p>
            <p className="mt-1 text-xs text-slate-500">
              Verified live via server auth
            </p>
          </div>

          <div className="rounded-2xl bg-white border border-slate-200 p-5 shadow-xs">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-slate-500 uppercase tracking-wider">
                Owned By You
              </span>
              <FolderLock className="h-4 w-4 text-emerald-600" />
            </div>
            <p className="mt-2 text-2xl font-bold text-slate-900">
              {ownedCount}
            </p>
            <p className="mt-1 text-xs text-slate-500">
              Full share, revoke &amp; delete rights
            </p>
          </div>

          <div className="rounded-2xl bg-white border border-slate-200 p-5 shadow-xs">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-slate-500 uppercase tracking-wider">
                Shared / Managed
              </span>
              <Users className="h-4 w-4 text-amber-600" />
            </div>
            <p className="mt-2 text-2xl font-bold text-slate-900">
              {sharedCount}
            </p>
            <p className="mt-1 text-xs text-slate-500">
              Instant revocation enforced (G2)
            </p>
          </div>

          <div className="rounded-2xl bg-white border border-slate-200 p-5 shadow-xs">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-slate-500 uppercase tracking-wider">
                Account Role
              </span>
              <ShieldCheck className="h-4 w-4 text-indigo-600" />
            </div>
            <div className="mt-2.5">
              <RoleBadge role={profile.role} />
            </div>
            <p className="mt-2 text-xs text-slate-500">
              {profile.role === "admin"
                ? "Platform & audit governance"
                : profile.role === "owner"
                ? "Upload & manage own files"
                : "View shared documents"}
            </p>
          </div>
        </div>
      )}

      {/* Search, filter & view controls */}
      <div className="rounded-2xl bg-white border border-slate-200 p-4 shadow-xs space-y-3">
        <div className="flex flex-col lg:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="absolute left-3.5 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-400" />
            <input
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search by title, description, or filename..."
              className="w-full rounded-xl border border-slate-300 pl-10 pr-3.5 py-2 text-sm text-slate-900 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/20"
            />
          </div>

          <div className="flex flex-wrap sm:flex-nowrap gap-2.5">
            <select
              value={mimeFilter}
              onChange={(e) => setMimeFilter(e.target.value)}
              aria-label="Filter by file type"
              className="rounded-xl border border-slate-300 px-3 py-2 text-sm text-slate-700 bg-white focus:border-indigo-500 focus:outline-none"
            >
              <option value="">All File Types</option>
              <option value="application/pdf">PDF Documents</option>
              <option value="image/*">Images (PNG/JPG/WebP)</option>
              <option value="text/*">Text / CSV / Markdown</option>
              <option value="application/json">JSON</option>
            </select>

            <input
              type="text"
              value={tagFilter}
              onChange={(e) => setTagFilter(e.target.value)}
              placeholder="Filter tag..."
              aria-label="Filter by tag"
              className="w-36 rounded-xl border border-slate-300 px-3 py-2 text-sm text-slate-900 focus:border-indigo-500 focus:outline-none"
            />

            <div className="inline-flex rounded-xl border border-slate-300 p-0.5 bg-slate-100">
              <button
                type="button"
                onClick={() => setViewMode("grid")}
                aria-label="Card view"
                className={`rounded-lg p-1.5 transition ${
                  viewMode === "grid"
                    ? "bg-white text-indigo-600 shadow-xs"
                    : "text-slate-500 hover:text-slate-800"
                }`}
              >
                <LayoutGrid className="h-4 w-4" />
              </button>
              <button
                type="button"
                onClick={() => setViewMode("table")}
                aria-label="Table view"
                className={`rounded-lg p-1.5 transition ${
                  viewMode === "table"
                    ? "bg-white text-indigo-600 shadow-xs"
                    : "text-slate-500 hover:text-slate-800"
                }`}
              >
                <List className="h-4 w-4" />
              </button>
            </div>
          </div>
        </div>

        {allowScopeSwitch && (
          <div className="flex flex-wrap gap-2 pt-1">
            {(
              [
                { key: "all", label: "All Accessible" },
                { key: "owned", label: "My Documents" },
                { key: "shared", label: "Shared With Me" },
              ] as const
            ).map((tab) => (
              <button
                key={tab.key}
                type="button"
                onClick={() => setScope(tab.key)}
                className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition ${
                  scope === tab.key
                    ? "bg-indigo-600 text-white"
                    : "bg-slate-100 text-slate-600 hover:bg-slate-200"
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        )}
      </div>

      {error && (
        <div className="flex items-start gap-2.5 rounded-xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-800">
          <AlertCircle className="h-4 w-4 mt-0.5 shrink-0 text-rose-600" />
          <span>{error}</span>
        </div>
      )}

      {loading ? (
        <div className="rounded-2xl bg-white border border-slate-200 p-10 text-center text-sm text-slate-500">
          Loading authorized documents...
        </div>
      ) : documents.length === 0 ? (
        <div className="rounded-2xl bg-white border border-slate-200 p-12 text-center">
          <FolderLock className="mx-auto h-10 w-10 text-slate-400 mb-3" />
          <h2 className="text-base font-semibold text-slate-900">
            No documents found
          </h2>
          <p className="mt-1 text-sm text-slate-500">
            {canUpload
              ? "Upload a confidential document or adjust your search filters."
              : "No documents have been shared with you matching your filters."}
          </p>
        </div>
      ) : viewMode === "grid" ? (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {documents.map((doc) => {
            const canManage =
              doc.access_level === "owner" || doc.access_level === "admin";
            return (
              <div
                key={doc.id}
                className="rounded-2xl bg-white border border-slate-200 p-5 shadow-xs flex flex-col justify-between hover:border-indigo-300 transition"
              >
                <div>
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <h3 className="font-semibold text-slate-900 truncate">
                        {doc.title}
                      </h3>
                      <p className="text-xs text-slate-500 truncate mt-0.5">
                        {doc.file_name}
                      </p>
                    </div>
                    <RoleBadge role={doc.access_level} />
                  </div>

                  {doc.description && (
                    <p className="mt-2.5 text-sm text-slate-600 line-clamp-2">
                      {doc.description}
                    </p>
                  )}

                  {doc.tags.length > 0 && (
                    <div className="mt-3 flex flex-wrap gap-1.5">
                      {doc.tags.map((tag) => (
                        <span
                          key={tag}
                          className="px-2 py-0.5 rounded-md bg-slate-100 text-slate-700 text-xs font-medium"
                        >
                          #{tag}
                        </span>
                      ))}
                    </div>
                  )}
                </div>

                <div className="mt-4 pt-4 border-t border-slate-100 space-y-3">
                  <div className="flex items-center justify-between text-xs text-slate-500">
                    <span>
                      {formatMimeLabel(doc.mime_type)} •{" "}
                      {formatBytes(doc.file_size)}
                    </span>
                    <span>{formatDateTime(doc.created_at)}</span>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    {doc.can_view && (
                      <button
                        type="button"
                        onClick={() => setPreviewDoc(doc)}
                        className="inline-flex items-center gap-1 rounded-lg bg-slate-100 hover:bg-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-800 transition"
                      >
                        <Eye className="h-3.5 w-3.5" />
                        View
                      </button>
                    )}
                    {doc.can_download ? (
                      <a
                        href={`/api/documents/${doc.id}/download`}
                        className="inline-flex items-center gap-1 rounded-lg bg-slate-100 hover:bg-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-800 transition"
                      >
                        <Download className="h-3.5 w-3.5" />
                        Download
                      </a>
                    ) : (
                      <span
                        title="Download permission is denied by the document owner"
                        className="inline-flex items-center gap-1 rounded-lg bg-amber-50 border border-amber-200 px-2.5 py-1.5 text-xs font-medium text-amber-800"
                      >
                        <Lock className="h-3.5 w-3.5" />
                        View Only
                      </span>
                    )}

                    {canManage && (
                      <>
                        <button
                          type="button"
                          onClick={() => setShareDoc(doc)}
                          className="inline-flex items-center gap-1 rounded-lg bg-indigo-50 hover:bg-indigo-100 px-2.5 py-1.5 text-xs font-semibold text-indigo-700 transition"
                        >
                          <Share2 className="h-3.5 w-3.5" />
                          Share
                          {typeof doc.share_count === "number"
                            ? ` (${doc.share_count})`
                            : ""}
                        </button>
                        <button
                          type="button"
                          onClick={() => setEditDoc(doc)}
                          aria-label="Edit metadata"
                          className="inline-flex items-center gap-1 rounded-lg bg-slate-100 hover:bg-slate-200 px-2.5 py-1.5 text-xs font-medium text-slate-700 transition"
                        >
                          <Pencil className="h-3.5 w-3.5" />
                        </button>
                        <button
                          type="button"
                          disabled={deletingId === doc.id}
                          onClick={() => handleDelete(doc)}
                          aria-label="Delete document"
                          className="inline-flex items-center gap-1 rounded-lg bg-rose-50 hover:bg-rose-100 px-2.5 py-1.5 text-xs font-medium text-rose-700 transition disabled:opacity-50"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      ) : (
        <div className="rounded-2xl bg-white border border-slate-200 shadow-xs overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-50 border-b border-slate-200 text-xs uppercase text-slate-500">
                <tr>
                  <th className="px-4 py-3 font-semibold">Document</th>
                  <th className="px-4 py-3 font-semibold">Type &amp; Size</th>
                  <th className="px-4 py-3 font-semibold">Owner</th>
                  <th className="px-4 py-3 font-semibold">Access</th>
                  <th className="px-4 py-3 font-semibold">Created</th>
                  <th className="px-4 py-3 font-semibold text-right">
                    Actions
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200">
                {documents.map((doc) => {
                  const canManage =
                    doc.access_level === "owner" ||
                    doc.access_level === "admin";
                  return (
                    <tr key={doc.id} className="hover:bg-slate-50/70">
                      <td className="px-4 py-3">
                        <p className="font-medium text-slate-900">
                          {doc.title}
                        </p>
                        <p className="text-xs text-slate-500">
                          {doc.file_name}
                        </p>
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-600">
                        {formatMimeLabel(doc.mime_type)} •{" "}
                        {formatBytes(doc.file_size)}
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-600">
                        {doc.owner_name ?? doc.owner_email ?? "Unknown"}
                      </td>
                      <td className="px-4 py-3">
                        <RoleBadge role={doc.access_level} />
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-500 whitespace-nowrap">
                        {formatDateTime(doc.created_at)}
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex justify-end gap-1.5">
                          {doc.can_view && (
                            <button
                              type="button"
                              onClick={() => setPreviewDoc(doc)}
                              className="rounded-lg p-1.5 text-slate-600 hover:bg-slate-100"
                              title="Preview"
                            >
                              <Eye className="h-4 w-4" />
                            </button>
                          )}
                          {doc.can_download ? (
                            <a
                              href={`/api/documents/${doc.id}/download`}
                              className="rounded-lg p-1.5 text-slate-600 hover:bg-slate-100"
                              title="Download"
                            >
                              <Download className="h-4 w-4" />
                            </a>
                          ) : (
                            <span
                              className="rounded-lg p-1.5 text-amber-600 cursor-not-allowed"
                              title="Download permission denied"
                            >
                              <Lock className="h-4 w-4" />
                            </span>
                          )}
                          {canManage && (
                            <>
                              <button
                                type="button"
                                onClick={() => setShareDoc(doc)}
                                className="rounded-lg p-1.5 text-indigo-600 hover:bg-indigo-50"
                                title="Share & Revoke"
                              >
                                <Share2 className="h-4 w-4" />
                              </button>
                              <button
                                type="button"
                                onClick={() => setEditDoc(doc)}
                                className="rounded-lg p-1.5 text-slate-600 hover:bg-slate-100"
                                title="Edit Metadata"
                              >
                                <Pencil className="h-4 w-4" />
                              </button>
                              <button
                                type="button"
                                disabled={deletingId === doc.id}
                                onClick={() => handleDelete(doc)}
                                className="rounded-lg p-1.5 text-rose-600 hover:bg-rose-50 disabled:opacity-50"
                                title="Delete"
                              >
                                <Trash2 className="h-4 w-4" />
                              </button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <UploadDocumentModal
        open={uploadOpen}
        onClose={() => setUploadOpen(false)}
        onUploaded={fetchDocuments}
      />

      {previewDoc && (
        <DocumentPreviewModal
          key={`preview-${previewDoc.id}`}
          document={previewDoc}
          onClose={() => setPreviewDoc(null)}
        />
      )}

      {shareDoc && (
        <ShareDocumentModal
          key={`share-${shareDoc.id}`}
          document={shareDoc}
          onClose={() => setShareDoc(null)}
          onChanged={fetchDocuments}
        />
      )}

      {editDoc && (
        <EditDocumentModal
          key={`edit-${editDoc.id}`}
          document={editDoc}
          onClose={() => setEditDoc(null)}
          onUpdated={fetchDocuments}
        />
      )}
    </div>
  );
}
