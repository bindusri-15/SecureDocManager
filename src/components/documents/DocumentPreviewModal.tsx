"use client";

import { useEffect, useState } from "react";
import {
  AlertCircle,
  Download,
  FileText,
  Lock,
  ShieldAlert,
  X,
} from "lucide-react";
import {
  formatBytes,
  formatMimeLabel,
  isInlinePreviewable,
} from "@/lib/format";
import type { DocumentWithAccess } from "@/lib/types";

export function DocumentPreviewModal({
  document,
  onClose,
}: {
  document: DocumentWithAccess | null;
  onClose: () => void;
}) {
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [objectUrl, setObjectUrl] = useState<string | null>(null);
  const [textContent, setTextContent] = useState<string | null>(null);

  useEffect(() => {
    if (!document) return;
    let active = true;
    let createdUrl: string | null = null;

    async function loadContent(doc: DocumentWithAccess) {
      setLoading(true);
      setError(null);
      setObjectUrl(null);
      setTextContent(null);

      try {
        const res = await fetch(`/api/documents/${doc.id}/content?mode=inline`, {
          cache: "no-store",
        });

        if (!res.ok) {
          const json = await res.json().catch(() => ({}));
          if (active) {
            setError(
              json.error ??
                (res.status === 403
                  ? "Access denied or permission has been revoked."
                  : "Unable to load document content.")
            );
          }
          return;
        }

        if (
          doc.mime_type === "text/plain" ||
          doc.mime_type === "text/csv" ||
          doc.mime_type === "text/markdown" ||
          doc.mime_type === "application/json"
        ) {
          const txt = await res.text();
          if (active) setTextContent(txt);
        } else {
          const blob = await res.blob();
          createdUrl = URL.createObjectURL(blob);
          if (active) setObjectUrl(createdUrl);
        }
      } catch {
        if (active) setError("Network error while fetching document.");
      } finally {
        if (active) setLoading(false);
      }
    }

    if (isInlinePreviewable(document.mime_type)) {
      loadContent(document);
    }

    return () => {
      active = false;
      if (createdUrl) URL.revokeObjectURL(createdUrl);
    };
  }, [document]);

  if (!document) return null;

  const canPreview = isInlinePreviewable(document.mime_type);

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/70 backdrop-blur-xs">
      <div className="w-full max-w-4xl max-h-[90vh] flex flex-col rounded-2xl bg-white border border-slate-200 shadow-2xl overflow-hidden">
        <div className="flex items-center justify-between gap-4 px-6 py-4 border-b border-slate-200">
          <div className="min-w-0">
            <h2 className="text-lg font-semibold text-slate-900 truncate">
              {document.title}
            </h2>
            <p className="text-xs text-slate-500 truncate">
              {document.file_name} • {formatMimeLabel(document.mime_type)} •{" "}
              {formatBytes(document.file_size)}
            </p>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            {document.can_download ? (
              <a
                href={`/api/documents/${document.id}/download`}
                className="inline-flex items-center gap-1.5 rounded-xl bg-indigo-600 hover:bg-indigo-500 px-3.5 py-2 text-xs font-semibold text-white transition"
              >
                <Download className="h-3.5 w-3.5" />
                Download
              </a>
            ) : (
              <span className="inline-flex items-center gap-1.5 rounded-xl bg-amber-50 border border-amber-200 px-3 py-2 text-xs font-semibold text-amber-800">
                <Lock className="h-3.5 w-3.5" />
                View Only (Download Denied)
              </span>
            )}
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
            >
              <X className="h-5 w-5" />
            </button>
          </div>
        </div>

        <div
          onContextMenu={(e) => {
            if (!document.can_download) e.preventDefault();
          }}
          className="flex-1 overflow-auto bg-slate-100 p-4 sm:p-6 min-h-[340px] flex flex-col"
        >
          {!canPreview ? (
            <div className="m-auto text-center max-w-sm py-10">
              <FileText className="mx-auto h-12 w-12 text-slate-400 mb-3" />
              <p className="text-sm font-medium text-slate-800">
                Inline preview is not available for{" "}
                {formatMimeLabel(document.mime_type)}.
              </p>
              <p className="mt-1 text-xs text-slate-500">
                Use the Download button above to inspect this file securely.
              </p>
            </div>
          ) : loading ? (
            <div className="m-auto text-sm text-slate-600">
              Verifying permissions and streaming file from private storage...
            </div>
          ) : error ? (
            <div className="m-auto max-w-md rounded-2xl bg-rose-50 border border-rose-200 p-5 text-center">
              <ShieldAlert className="mx-auto h-8 w-8 text-rose-600 mb-2" />
              <p className="text-sm font-semibold text-rose-900">
                Access Blocked
              </p>
              <p className="mt-1 text-xs text-rose-700">{error}</p>
            </div>
          ) : textContent !== null ? (
            <pre className="w-full rounded-xl bg-white border border-slate-200 p-4 text-xs sm:text-sm font-mono text-slate-800 whitespace-pre-wrap overflow-x-auto">
              {textContent}
            </pre>
          ) : objectUrl && document.mime_type === "application/pdf" ? (
            <iframe
              src={document.can_download ? objectUrl : `${objectUrl}#toolbar=0`}
              title={document.title}
              className="w-full h-[65vh] rounded-xl border border-slate-200 bg-white"
            />
          ) : objectUrl && document.mime_type.startsWith("image/") ? (
            <div className="m-auto">
              {/* eslint-disable-next-line @next/next/no-img-element */}
              <img
                src={objectUrl}
                alt={document.title}
                className="max-h-[65vh] rounded-xl border border-slate-200 shadow-sm object-contain bg-white"
              />
            </div>
          ) : (
            <div className="m-auto flex items-center gap-2 text-sm text-slate-600">
              <AlertCircle className="h-4 w-4" />
              Unable to render preview.
            </div>
          )}
        </div>

        <div className="px-6 py-3 bg-white border-t border-slate-200 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500">
          <span>SHA-256: {document.sha256_checksum.slice(0, 20)}…</span>
          <span>Owner: {document.owner_name ?? document.owner_email ?? "Unknown"}</span>
        </div>
      </div>
    </div>
  );
}
