import crypto from "node:crypto";
import { AppError } from "@/lib/http";
import {
  assertCanUploadDocument,
  assertDocumentDownloadAccess,
  assertDocumentManageAccess,
  assertDocumentReadAccess,
  resolveDocumentCapabilities,
} from "@/lib/security/authz";
import type { AuditEventInput, RequestAuditContext } from "@/lib/security/audit";
import { validateUploadFile } from "@/lib/validation";
import type {
  DocumentRecord,
  DocumentShareRecord,
  DocumentWithAccess,
  UserProfile,
} from "@/lib/types";

export interface DocumentStore {
  getDocumentById(id: string): Promise<DocumentRecord | null>;
  getProfileById(id: string): Promise<UserProfile | null>;
  getProfileByEmail(email: string): Promise<UserProfile | null>;
  getShare(documentId: string, userId: string): Promise<DocumentShareRecord | null>;
  listDocumentsForUser(params: {
    actor: UserProfile;
    q: string;
    scope: "all" | "owned" | "shared";
    mimeType: string;
    tag: string;
    limit: number;
    offset: number;
  }): Promise<{ documents: DocumentWithAccess[]; total: number }>;
  insertDocument(doc: Omit<DocumentRecord, "created_at" | "updated_at">): Promise<DocumentRecord>;
  updateDocument(
    id: string,
    patch: Partial<Pick<DocumentRecord, "title" | "description" | "tags">>
  ): Promise<DocumentRecord>;
  deleteDocument(id: string): Promise<void>;
  listShares(documentId: string): Promise<DocumentShareRecord[]>;
  upsertShare(params: {
    documentId: string;
    recipientUserId: string;
    sharedByUserId: string;
    canView: boolean;
    canDownload: boolean;
  }): Promise<DocumentShareRecord>;
  updateSharePermissions(params: {
    documentId: string;
    recipientUserId: string;
    canView: boolean;
    canDownload: boolean;
  }): Promise<DocumentShareRecord | null>;
  deleteShare(documentId: string, recipientUserId: string): Promise<boolean>;
  uploadBinary(path: string, data: Uint8Array, mimeType: string): Promise<void>;
  downloadBinary(path: string): Promise<Uint8Array>;
  deleteBinary(path: string): Promise<void>;
  audit(event: AuditEventInput): Promise<unknown>;
}

export async function listAccessibleDocuments(
  store: DocumentStore,
  actor: UserProfile,
  filter: {
    q: string;
    scope: "all" | "owned" | "shared";
    mimeType: string;
    tag: string;
    limit: number;
    offset: number;
  }
) {
  return store.listDocumentsForUser({
    actor,
    q: filter.q,
    scope: filter.scope,
    mimeType: filter.mimeType,
    tag: filter.tag,
    limit: filter.limit,
    offset: filter.offset,
  });
}

export async function getDocumentForUser(
  store: DocumentStore,
  actor: UserProfile,
  documentId: string,
  auditCtx?: RequestAuditContext
): Promise<DocumentWithAccess> {
  const doc = await store.getDocumentById(documentId);
  if (!doc) {
    throw new AppError(404, "Document not found", "DOCUMENT_NOT_FOUND");
  }

  const share =
    doc.owner_id === actor.id || actor.role === "admin"
      ? null
      : await store.getShare(doc.id, actor.id);

  try {
    const accessLevel = assertDocumentReadAccess(actor, doc, share);
    const { canView, canDownload } = resolveDocumentCapabilities(actor, doc, share);
    const owner = await store.getProfileById(doc.owner_id);
    const shares =
      accessLevel === "owner" || accessLevel === "admin"
        ? await store.listShares(doc.id)
        : [];

    return {
      ...doc,
      owner_name: owner?.full_name ?? null,
      owner_email: owner?.email ?? null,
      access_level: accessLevel,
      can_view: canView,
      can_download: canDownload,
      share_count: shares.length,
    };
  } catch (err) {
    await store.audit({
      actorId: actor.id,
      actorEmail: actor.email,
      action: "document.access_denied",
      resourceType: "document",
      resourceId: doc.id,
      status: "denied",
      ipAddress: auditCtx?.ipAddress ?? null,
      userAgent: auditCtx?.userAgent ?? null,
      metadata: { reason: "unauthorized_metadata_read" },
    });
    throw err;
  }
}

export async function streamDocumentContent(
  store: DocumentStore,
  actor: UserProfile,
  documentId: string,
  mode: "inline" | "attachment",
  auditCtx?: RequestAuditContext
): Promise<{
  bytes: Uint8Array;
  mimeType: string;
  fileName: string;
  fileSize: number;
  mode: "inline" | "attachment";
}> {
  const doc = await store.getDocumentById(documentId);
  if (!doc) {
    throw new AppError(404, "Document not found", "DOCUMENT_NOT_FOUND");
  }

  const share =
    doc.owner_id === actor.id || actor.role === "admin"
      ? null
      : await store.getShare(doc.id, actor.id);

  try {
    if (mode === "attachment") {
      assertDocumentDownloadAccess(actor, doc, share);
    } else {
      assertDocumentReadAccess(actor, doc, share);
    }
  } catch (err) {
    await store.audit({
      actorId: actor.id,
      actorEmail: actor.email,
      action: mode === "attachment" ? "document.download_denied" : "document.view_denied",
      resourceType: "document",
      resourceId: doc.id,
      status: "denied",
      ipAddress: auditCtx?.ipAddress ?? null,
      userAgent: auditCtx?.userAgent ?? null,
      metadata: {
        mode,
        file_name: doc.file_name,
        can_view: share?.can_view ?? false,
        can_download: share?.can_download ?? false,
      },
    });
    throw err;
  }

  const bytes = await store.downloadBinary(doc.storage_path);

  await store.audit({
    actorId: actor.id,
    actorEmail: actor.email,
    action: mode === "attachment" ? "document.download" : "document.view",
    resourceType: "document",
    resourceId: doc.id,
    status: "success",
    ipAddress: auditCtx?.ipAddress ?? null,
    userAgent: auditCtx?.userAgent ?? null,
    metadata: {
      mode,
      file_name: doc.file_name,
      file_size: doc.file_size,
    },
  });

  return {
    bytes,
    mimeType: doc.mime_type,
    fileName: doc.file_name,
    fileSize: doc.file_size,
    mode,
  };
}

export async function uploadDocument(
  store: DocumentStore,
  actor: UserProfile,
  input: {
    title: string;
    description: string;
    tags: string[];
    file: { name: string; size: number; type: string; bytes: Uint8Array };
  },
  auditCtx?: RequestAuditContext
): Promise<DocumentRecord> {
  try {
    assertCanUploadDocument(actor);
  } catch (err) {
    await store.audit({
      actorId: actor.id,
      actorEmail: actor.email,
      action: "document.upload_denied",
      resourceType: "document",
      resourceId: null,
      status: "denied",
      ipAddress: auditCtx?.ipAddress ?? null,
      userAgent: auditCtx?.userAgent ?? null,
      metadata: { role: actor.role },
    });
    throw err;
  }

  const fileCheck = validateUploadFile({
    name: input.file.name,
    size: input.file.size,
    type: input.file.type,
  });

  if (!fileCheck.ok) {
    throw new AppError(400, fileCheck.error, "INVALID_FILE");
  }

  const documentId = crypto.randomUUID();
  const storagePath = `${actor.id}/${documentId}/${fileCheck.sanitizedName}`;
  const checksum = crypto
    .createHash("sha256")
    .update(input.file.bytes)
    .digest("hex");

  await store.uploadBinary(storagePath, input.file.bytes, fileCheck.mimeType);

  try {
    const inserted = await store.insertDocument({
      id: documentId,
      owner_id: actor.id,
      title: input.title,
      description: input.description,
      file_name: fileCheck.sanitizedName,
      file_size: input.file.bytes.byteLength,
      mime_type: fileCheck.mimeType,
      storage_path: storagePath,
      sha256_checksum: checksum,
      tags: input.tags,
    });

    await store.audit({
      actorId: actor.id,
      actorEmail: actor.email,
      action: "document.upload",
      resourceType: "document",
      resourceId: inserted.id,
      status: "success",
      ipAddress: auditCtx?.ipAddress ?? null,
      userAgent: auditCtx?.userAgent ?? null,
      metadata: {
        title: inserted.title,
        file_name: inserted.file_name,
        file_size: inserted.file_size,
        mime_type: inserted.mime_type,
        sha256_checksum: inserted.sha256_checksum,
      },
    });

    return inserted;
  } catch (err) {
    // Rollback private storage object if metadata insert fails
    try {
      await store.deleteBinary(storagePath);
    } catch {
      // Ignore rollback cleanup failure
    }
    throw err;
  }
}

export async function updateDocumentMetadata(
  store: DocumentStore,
  actor: UserProfile,
  documentId: string,
  patch: Partial<Pick<DocumentRecord, "title" | "description" | "tags">>,
  auditCtx?: RequestAuditContext
): Promise<DocumentRecord> {
  const doc = await store.getDocumentById(documentId);
  if (!doc) {
    throw new AppError(404, "Document not found", "DOCUMENT_NOT_FOUND");
  }

  try {
    assertDocumentManageAccess(actor, doc);
  } catch (err) {
    await store.audit({
      actorId: actor.id,
      actorEmail: actor.email,
      action: "document.update_denied",
      resourceType: "document",
      resourceId: doc.id,
      status: "denied",
      ipAddress: auditCtx?.ipAddress ?? null,
      userAgent: auditCtx?.userAgent ?? null,
      metadata: { owner_id: doc.owner_id },
    });
    throw err;
  }

  const updated = await store.updateDocument(doc.id, patch);

  await store.audit({
    actorId: actor.id,
    actorEmail: actor.email,
    action: "document.update",
    resourceType: "document",
    resourceId: doc.id,
    status: "success",
    ipAddress: auditCtx?.ipAddress ?? null,
    userAgent: auditCtx?.userAgent ?? null,
    metadata: { updated_fields: Object.keys(patch) },
  });

  return updated;
}

export async function deleteDocument(
  store: DocumentStore,
  actor: UserProfile,
  documentId: string,
  auditCtx?: RequestAuditContext
): Promise<void> {
  const doc = await store.getDocumentById(documentId);
  if (!doc) {
    throw new AppError(404, "Document not found", "DOCUMENT_NOT_FOUND");
  }

  try {
    assertDocumentManageAccess(actor, doc);
  } catch (err) {
    await store.audit({
      actorId: actor.id,
      actorEmail: actor.email,
      action: "document.delete_denied",
      resourceType: "document",
      resourceId: doc.id,
      status: "denied",
      ipAddress: auditCtx?.ipAddress ?? null,
      userAgent: auditCtx?.userAgent ?? null,
      metadata: { owner_id: doc.owner_id },
    });
    throw err;
  }

  await store.deleteBinary(doc.storage_path);
  await store.deleteDocument(doc.id);

  await store.audit({
    actorId: actor.id,
    actorEmail: actor.email,
    action: "document.delete",
    resourceType: "document",
    resourceId: doc.id,
    status: "success",
    ipAddress: auditCtx?.ipAddress ?? null,
    userAgent: auditCtx?.userAgent ?? null,
    metadata: {
      title: doc.title,
      file_name: doc.file_name,
      owner_id: doc.owner_id,
    },
  });
}

export async function listDocumentShares(
  store: DocumentStore,
  actor: UserProfile,
  documentId: string
): Promise<DocumentShareRecord[]> {
  const doc = await store.getDocumentById(documentId);
  if (!doc) {
    throw new AppError(404, "Document not found", "DOCUMENT_NOT_FOUND");
  }

  assertDocumentManageAccess(actor, doc);
  return store.listShares(doc.id);
}

export async function grantDocumentShare(
  store: DocumentStore,
  actor: UserProfile,
  documentId: string,
  input: {
    recipientEmail?: string;
    recipientUserId?: string;
    canView?: boolean;
    canDownload?: boolean;
  },
  auditCtx?: RequestAuditContext
): Promise<DocumentShareRecord> {
  const doc = await store.getDocumentById(documentId);
  if (!doc) {
    throw new AppError(404, "Document not found", "DOCUMENT_NOT_FOUND");
  }

  try {
    assertDocumentManageAccess(actor, doc);
  } catch (err) {
    await store.audit({
      actorId: actor.id,
      actorEmail: actor.email,
      action: "document.share_denied",
      resourceType: "document",
      resourceId: doc.id,
      status: "denied",
      ipAddress: auditCtx?.ipAddress ?? null,
      userAgent: auditCtx?.userAgent ?? null,
      metadata: { owner_id: doc.owner_id },
    });
    throw err;
  }

  const recipient = input.recipientUserId
    ? await store.getProfileById(input.recipientUserId)
    : input.recipientEmail
    ? await store.getProfileByEmail(input.recipientEmail)
    : null;

  if (!recipient) {
    throw new AppError(404, "Target user not found", "RECIPIENT_NOT_FOUND");
  }
  if (!recipient.is_active) {
    throw new AppError(
      400,
      "Cannot share documents with a suspended user",
      "RECIPIENT_INACTIVE"
    );
  }
  if (recipient.id === doc.owner_id) {
    throw new AppError(
      400,
      "The document owner already has full access",
      "CANNOT_SHARE_WITH_OWNER"
    );
  }

  // Deny-by-default: never auto-grant View or Download unless explicitly true
  const canView = input.canView === true;
  const canDownload = input.canDownload === true;

  const share = await store.upsertShare({
    documentId: doc.id,
    recipientUserId: recipient.id,
    sharedByUserId: actor.id,
    canView,
    canDownload,
  });

  await store.audit({
    actorId: actor.id,
    actorEmail: actor.email,
    action: "document.share_grant",
    resourceType: "document",
    resourceId: doc.id,
    status: "success",
    ipAddress: auditCtx?.ipAddress ?? null,
    userAgent: auditCtx?.userAgent ?? null,
    metadata: {
      shared_with_user_id: recipient.id,
      shared_with_email: recipient.email,
      permission: "viewer",
      can_view: canView,
      can_download: canDownload,
    },
  });

  return share;
}

export async function updateDocumentSharePermissions(
  store: DocumentStore,
  actor: UserProfile,
  documentId: string,
  targetUserId: string,
  permissions: { canView: boolean; canDownload: boolean },
  auditCtx?: RequestAuditContext
): Promise<DocumentShareRecord> {
  const doc = await store.getDocumentById(documentId);
  if (!doc) {
    throw new AppError(404, "Document not found", "DOCUMENT_NOT_FOUND");
  }

  try {
    assertDocumentManageAccess(actor, doc);
  } catch (err) {
    await store.audit({
      actorId: actor.id,
      actorEmail: actor.email,
      action: "document.share_update_denied",
      resourceType: "document",
      resourceId: doc.id,
      status: "denied",
      ipAddress: auditCtx?.ipAddress ?? null,
      userAgent: auditCtx?.userAgent ?? null,
      metadata: { target_user_id: targetUserId, owner_id: doc.owner_id },
    });
    throw err;
  }

  const updated = await store.updateSharePermissions({
    documentId: doc.id,
    recipientUserId: targetUserId,
    canView: permissions.canView === true,
    canDownload: permissions.canDownload === true,
  });

  if (!updated) {
    throw new AppError(404, "Share grant not found", "SHARE_NOT_FOUND");
  }

  await store.audit({
    actorId: actor.id,
    actorEmail: actor.email,
    action: "document.share_update",
    resourceType: "document",
    resourceId: doc.id,
    status: "success",
    ipAddress: auditCtx?.ipAddress ?? null,
    userAgent: auditCtx?.userAgent ?? null,
    metadata: {
      target_user_id: targetUserId,
      can_view: updated.can_view,
      can_download: updated.can_download,
    },
  });

  return updated;
}

export async function revokeDocumentShare(
  store: DocumentStore,
  actor: UserProfile,
  documentId: string,
  targetUserId: string,
  auditCtx?: RequestAuditContext
): Promise<void> {
  const doc = await store.getDocumentById(documentId);
  if (!doc) {
    throw new AppError(404, "Document not found", "DOCUMENT_NOT_FOUND");
  }

  try {
    assertDocumentManageAccess(actor, doc);
  } catch (err) {
    await store.audit({
      actorId: actor.id,
      actorEmail: actor.email,
      action: "document.revoke_denied",
      resourceType: "document",
      resourceId: doc.id,
      status: "denied",
      ipAddress: auditCtx?.ipAddress ?? null,
      userAgent: auditCtx?.userAgent ?? null,
      metadata: { target_user_id: targetUserId, owner_id: doc.owner_id },
    });
    throw err;
  }

  const deleted = await store.deleteShare(doc.id, targetUserId);
  if (!deleted) {
    throw new AppError(404, "Share grant not found", "SHARE_NOT_FOUND");
  }

  await store.audit({
    actorId: actor.id,
    actorEmail: actor.email,
    action: "document.share_revoke",
    resourceType: "document",
    resourceId: doc.id,
    status: "success",
    ipAddress: auditCtx?.ipAddress ?? null,
    userAgent: auditCtx?.userAgent ?? null,
    metadata: { revoked_user_id: targetUserId },
  });
}
