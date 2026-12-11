import { AppError } from "@/lib/http";
import type { DocumentRecord, UserProfile } from "@/lib/types";

/**
 * Pure server-side authorization predicates (G1, G2, G4).
 * Separated from Next.js I/O so they can be enforced consistently
 * across Route Handlers and tested deterministically.
 */

export function assertActiveProfile(profile: UserProfile | null | undefined): asserts profile is UserProfile {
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

export function resolveDocumentAccessLevel(
  actor: UserProfile,
  document: Pick<DocumentRecord, "owner_id">,
  hasActiveShare: boolean
): "owner" | "admin" | "viewer" | null {
  if (!actor.is_active) return null;
  if (document.owner_id === actor.id) return "owner";
  if (actor.role === "admin") return "admin";
  if (hasActiveShare) return "viewer";
  return null;
}

/**
 * Enforces G1 & G2: verifies live read/view/download access.
 */
export function assertDocumentReadAccess(
  actor: UserProfile,
  document: Pick<DocumentRecord, "owner_id">,
  hasActiveShare: boolean
): "owner" | "admin" | "viewer" {
  assertActiveProfile(actor);
  const level = resolveDocumentAccessLevel(actor, document, hasActiveShare);
  if (!level) {
    throw new AppError(
      403,
      "You do not have permission to access this document",
      "DOCUMENT_ACCESS_DENIED"
    );
  }
  return level;
}

/**
 * Enforces G4: ONLY the document owner or an active admin
 * can share, revoke shares, modify metadata, or delete a document.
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
