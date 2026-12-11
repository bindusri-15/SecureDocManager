import { AppError } from "@/lib/http";
import type {
  DocumentRecord,
  DocumentShareRecord,
  UserProfile,
} from "@/lib/types";

export type SharePermissionSnapshot =
  | Pick<DocumentShareRecord, "can_view" | "can_download">
  | null
  | undefined;

/**
 * Pure server-side authorization predicates (G1, G2, G4 + granular View/Download).
 * Separated from Next.js I/O so they can be enforced consistently
 * across Route Handlers and tested deterministically.
 */

export function assertActiveProfile(
  profile: UserProfile | null | undefined
): asserts profile is UserProfile {
  if (!profile) {
    throw new AppError(403, "User profile not found", "PROFILE_MISSING");
  }
  if (!profile.is_active) {
    throw new AppError(
      403,
      "Your account has been suspended. Contact an administrator.",
      "ACCOUNT_SUSPENDED"
    );
  }
}

export function assertCanUploadDocument(actor: UserProfile): void {
  assertActiveProfile(actor);
  if (actor.role !== "owner" && actor.role !== "admin") {
    throw new AppError(
      403,
      "Viewer accounts do not have permission to upload documents",
      "UPLOAD_FORBIDDEN"
    );
  }
}

export function resolveDocumentCapabilities(
  actor: UserProfile,
  document: Pick<DocumentRecord, "owner_id">,
  share: SharePermissionSnapshot
): {
  accessLevel: "owner" | "admin" | "viewer" | null;
  canView: boolean;
  canDownload: boolean;
} {
  if (!actor.is_active) {
    return { accessLevel: null, canView: false, canDownload: false };
  }
  if (document.owner_id === actor.id) {
    return { accessLevel: "owner", canView: true, canDownload: true };
  }
  if (actor.role === "admin") {
    return { accessLevel: "admin", canView: true, canDownload: true };
  }
  // Deny-by-default: View must be explicitly allowed; Download additionally requires View
  if (share && share.can_view === true) {
    return {
      accessLevel: "viewer",
      canView: true,
      canDownload: share.can_download === true,
    };
  }
  return { accessLevel: null, canView: false, canDownload: false };
}

export function resolveDocumentAccessLevel(
  actor: UserProfile,
  document: Pick<DocumentRecord, "owner_id">,
  share: SharePermissionSnapshot
): "owner" | "admin" | "viewer" | null {
  return resolveDocumentCapabilities(actor, document, share).accessLevel;
}

/**
 * Enforces G1 & G2: verifies live view/read permission (`can_view = true`).
 */
export function assertDocumentReadAccess(
  actor: UserProfile,
  document: Pick<DocumentRecord, "owner_id">,
  share: SharePermissionSnapshot
): "owner" | "admin" | "viewer" {
  assertActiveProfile(actor);
  const { accessLevel, canView } = resolveDocumentCapabilities(
    actor,
    document,
    share
  );
  if (!accessLevel || !canView) {
    throw new AppError(
      403,
      "You do not have permission to view this document",
      "DOCUMENT_ACCESS_DENIED"
    );
  }
  return accessLevel;
}

/**
 * Enforces granular Download Permission:
 * - Requires BOTH `can_view === true` AND `can_download === true` for shared recipients.
 * - If View is denied, Download is ALSO denied even if `can_download` was toggled on.
 */
export function assertDocumentDownloadAccess(
  actor: UserProfile,
  document: Pick<DocumentRecord, "owner_id">,
  share: SharePermissionSnapshot
): "owner" | "admin" | "viewer" {
  assertActiveProfile(actor);
  const { accessLevel, canView, canDownload } = resolveDocumentCapabilities(
    actor,
    document,
    share
  );
  if (!accessLevel || !canView) {
    throw new AppError(
      403,
      "View permission is required to access or download this document",
      "DOCUMENT_ACCESS_DENIED"
    );
  }
  if (!canDownload) {
    throw new AppError(
      403,
      "Download permission is denied for this document",
      "DOCUMENT_DOWNLOAD_DENIED"
    );
  }
  return accessLevel;
}

/**
 * Enforces G4: ONLY the document owner or an active admin
 * can share, update share permissions, revoke shares, modify metadata, or delete a document.
 */
export function assertDocumentManageAccess(
  actor: UserProfile,
  document: Pick<DocumentRecord, "owner_id">
): "owner" | "admin" {
  assertActiveProfile(actor);
  if (document.owner_id === actor.id) return "owner";
  if (actor.role === "admin") return "admin";

  throw new AppError(
    403,
    "Only the document owner or an authorized administrator can perform this action",
    "DOCUMENT_MANAGE_FORBIDDEN"
  );
}

export function assertAdminAccess(actor: UserProfile): void {
  assertActiveProfile(actor);
  if (actor.role !== "admin") {
    throw new AppError(
      403,
      "Administrator privileges are required for this operation",
      "ADMIN_REQUIRED"
    );
  }
}

export function assertAdminCanModifyTarget(
  actor: UserProfile,
  targetUserId: string
): void {
  assertAdminAccess(actor);
  if (actor.id === targetUserId) {
    throw new AppError(
      400,
      "Administrators cannot modify their own role or activation status",
      "SELF_MODIFICATION_FORBIDDEN"
    );
  }
}
