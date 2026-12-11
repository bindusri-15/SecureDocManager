import crypto from "node:crypto";
import { computeCanonicalAuditHash } from "@/lib/security/audit";
import type { AuditEventInput } from "@/lib/security/audit";
import type { DocumentStore } from "@/lib/security/documents-service";
import type {
  AuditLogRecord,
  DocumentRecord,
  DocumentShareRecord,
  DocumentWithAccess,
  UserProfile,
} from "@/lib/types";

export class InMemoryDocumentStore implements DocumentStore {
  public profiles = new Map<string, UserProfile>();
  public documents = new Map<string, DocumentRecord>();
  public shares = new Map<string, DocumentShareRecord>();
  public binaries = new Map<string, Uint8Array>();
  public auditLogs: AuditLogRecord[] = [];

  seedProfile(profile: UserProfile) {
    this.profiles.set(profile.id, profile);
  }

  async getDocumentById(id: string): Promise<DocumentRecord | null> {
    return this.documents.get(id) ?? null;
  }

  async getProfileById(id: string): Promise<UserProfile | null> {
    return this.profiles.get(id) ?? null;
  }

  async getProfileByEmail(email: string): Promise<UserProfile | null> {
    const target = email.toLowerCase();
    for (const p of this.profiles.values()) {
      if (p.email.toLowerCase() === target) return p;
    }
    return null;
  }

  async getShare(
    documentId: string,
    userId: string
  ): Promise<DocumentShareRecord | null> {
    return this.shares.get(`${documentId}:${userId}`) ?? null;
  }

  async listDocumentsForUser(params: {
    actor: UserProfile;
    q: string;
    scope: "all" | "owned" | "shared";
    mimeType: string;
    tag: string;
    limit: number;
    offset: number;
  }): Promise<{ documents: DocumentWithAccess[]; total: number }> {
    const { actor, q, scope, mimeType, tag, limit, offset } = params;
    const result: DocumentWithAccess[] = [];

    for (const doc of this.documents.values()) {
      const isOwner = doc.owner_id === actor.id;
      const isAdmin = actor.role === "admin";
      const share = this.shares.get(`${doc.id}:${actor.id}`);
      const hasViewShare = Boolean(share && share.can_view === true);

      if (scope === "owned" && !isOwner) continue;
      if (scope === "shared" && !hasViewShare) continue;
      if (scope === "all" && !isOwner && !isAdmin && !hasViewShare) continue;

      if (q) {
        const needle = q.toLowerCase();
        const hay = `${doc.title} ${doc.description} ${doc.file_name}`.toLowerCase();
        if (!hay.includes(needle)) continue;
      }
      if (mimeType && doc.mime_type !== mimeType) continue;
      if (tag && !doc.tags.includes(tag)) continue;

      const owner = this.profiles.get(doc.owner_id);
      const accessLevel = isOwner ? "owner" : isAdmin ? "admin" : "viewer";
      result.push({
        ...doc,
        owner_name: owner?.full_name ?? null,
        owner_email: owner?.email ?? null,
        access_level: accessLevel,
        can_view: isOwner || isAdmin ? true : Boolean(share?.can_view),
        can_download:
          isOwner || isAdmin
            ? true
            : Boolean(share?.can_view && share?.can_download),
      });
    }

    return {
      documents: result.slice(offset, offset + limit),
      total: result.length,
    };
  }

  async insertDocument(
    doc: Omit<DocumentRecord, "created_at" | "updated_at">
  ): Promise<DocumentRecord> {
    const now = new Date().toISOString();
    const full: DocumentRecord = { ...doc, created_at: now, updated_at: now };
    this.documents.set(full.id, full);
    return full;
  }

  async updateDocument(
    id: string,
    patch: Partial<Pick<DocumentRecord, "title" | "description" | "tags">>
  ): Promise<DocumentRecord> {
    const existing = this.documents.get(id);
    if (!existing) throw new Error("Document missing");
    const updated: DocumentRecord = {
      ...existing,
      ...patch,
      updated_at: new Date().toISOString(),
    };
    this.documents.set(id, updated);
    return updated;
  }

  async deleteDocument(id: string): Promise<void> {
    this.documents.delete(id);
    for (const key of Array.from(this.shares.keys())) {
      if (key.startsWith(`${id}:`)) this.shares.delete(key);
    }
  }

  async listShares(documentId: string): Promise<DocumentShareRecord[]> {
    const out: DocumentShareRecord[] = [];
    for (const share of this.shares.values()) {
      if (share.document_id === documentId) {
        const recipient = this.profiles.get(share.shared_with_user_id) ?? null;
        out.push({
          ...share,
          recipient: recipient
            ? {
                id: recipient.id,
                email: recipient.email,
                full_name: recipient.full_name,
                role: recipient.role,
                is_active: recipient.is_active,
              }
            : null,
        });
      }
    }
    return out;
  }

  async upsertShare(params: {
    documentId: string;
    recipientUserId: string;
    sharedByUserId: string;
    canView: boolean;
    canDownload: boolean;
  }): Promise<DocumentShareRecord> {
    const key = `${params.documentId}:${params.recipientUserId}`;
    const existing = this.shares.get(key);
    const share: DocumentShareRecord = {
      id: existing?.id ?? crypto.randomUUID(),
      document_id: params.documentId,
      shared_with_user_id: params.recipientUserId,
      shared_by_user_id: params.sharedByUserId,
      permission: "viewer",
      can_view: params.canView === true,
      can_download: params.canDownload === true,
      created_at: existing?.created_at ?? new Date().toISOString(),
    };
    this.shares.set(key, share);
    return share;
  }

  async updateSharePermissions(params: {
    documentId: string;
    recipientUserId: string;
    canView: boolean;
    canDownload: boolean;
  }): Promise<DocumentShareRecord | null> {
    const key = `${params.documentId}:${params.recipientUserId}`;
    const existing = this.shares.get(key);
    if (!existing) return null;
    const updated: DocumentShareRecord = {
      ...existing,
      can_view: params.canView === true,
      can_download: params.canDownload === true,
    };
    this.shares.set(key, updated);
    return updated;
  }

  async deleteShare(documentId: string, recipientUserId: string): Promise<boolean> {
    return this.shares.delete(`${documentId}:${recipientUserId}`);
  }

  async uploadBinary(path: string, data: Uint8Array): Promise<void> {
    this.binaries.set(path, data);
  }

  async downloadBinary(path: string): Promise<Uint8Array> {
    const buf = this.binaries.get(path);
    if (!buf) throw new Error("Binary missing");
    return buf;
  }

  async deleteBinary(path: string): Promise<void> {
    this.binaries.delete(path);
  }

  async audit(event: AuditEventInput): Promise<AuditLogRecord> {
    const prev = this.auditLogs[this.auditLogs.length - 1];
    const seqNum = (prev?.seq_num ?? 0) + 1;
    const prevHash = prev?.row_hash ?? "GENESIS";
    const createdAt = new Date().toISOString();
    const metadata = event.metadata ?? {};

    const rowHash = computeCanonicalAuditHash({
      created_at: createdAt,
      actor_id: event.actorId,
      actor_email: event.actorEmail,
      action: event.action,
      resource_type: event.resourceType,
      resource_id: event.resourceId ?? null,
      status: event.status,
      ip_address: event.ipAddress ?? null,
      user_agent: event.userAgent ?? null,
      metadata,
      prev_hash: prevHash,
    });

    const record: AuditLogRecord = {
      seq_num: seqNum,
      id: crypto.randomUUID(),
      created_at: createdAt,
      actor_id: event.actorId,
      actor_email: event.actorEmail,
      action: event.action,
      resource_type: event.resourceType,
      resource_id: event.resourceId ?? null,
      status: event.status,
      ip_address: event.ipAddress ?? null,
      user_agent: event.userAgent ?? null,
      metadata,
      prev_hash: prevHash,
      row_hash: rowHash,
    };

    this.auditLogs.push(record);
    return record;
  }
}
