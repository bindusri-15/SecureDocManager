import "server-only";
import { AppError } from "@/lib/http";
import { createSupabaseAdminClient } from "@/lib/supabase/admin";
import { recordAuditEvent } from "@/lib/security/audit.server";
import type { DocumentStore } from "@/lib/security/documents-service";
import type {
  DocumentRecord,
  DocumentShareRecord,
  DocumentWithAccess,
  UserProfile,
} from "@/lib/types";

const BUCKET_NAME = "documents";

function sanitizePostgrestLike(input: string): string {
  return input.replace(/[,()%*_\\]/g, " ").trim();
}

export class SupabaseDocumentStore implements DocumentStore {
  private get admin() {
    return createSupabaseAdminClient();
  }

  async getDocumentById(id: string): Promise<DocumentRecord | null> {
    const { data, error } = await this.admin
      .from("documents")
      .select("*")
      .eq("id", id)
      .maybeSingle();

    if (error) {
      throw new AppError(500, `Failed to load document: ${error.message}`);
    }
    return (data as DocumentRecord | null) ?? null;
  }

  async getProfileById(id: string): Promise<UserProfile | null> {
    const { data, error } = await this.admin
      .from("profiles")
      .select("*")
      .eq("id", id)
      .maybeSingle();

    if (error) {
      throw new AppError(500, `Failed to load profile: ${error.message}`);
    }
    return (data as UserProfile | null) ?? null;
  }

  async getProfileByEmail(email: string): Promise<UserProfile | null> {
    const { data, error } = await this.admin
      .from("profiles")
      .select("*")
      .eq("email", email.toLowerCase())
      .maybeSingle();

    if (error) {
      throw new AppError(500, `Failed to lookup user: ${error.message}`);
    }
    return (data as UserProfile | null) ?? null;
  }

  async getShare(
    documentId: string,
    userId: string
  ): Promise<DocumentShareRecord | null> {
    const { data, error } = await this.admin
      .from("document_shares")
      .select("*")
      .eq("document_id", documentId)
      .eq("shared_with_user_id", userId)
      .maybeSingle();

    if (error) {
      throw new AppError(500, `Failed to verify share status: ${error.message}`);
    }
    return (data as DocumentShareRecord | null) ?? null;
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

    // Fetch live shared document grants where can_view is explicitly true
    const { data: shareRows, error: shareErr } = await this.admin
      .from("document_shares")
      .select("document_id, can_view, can_download")
      .eq("shared_with_user_id", actor.id)
      .eq("can_view", true);

    if (shareErr) {
      throw new AppError(500, `Failed to list shares: ${shareErr.message}`);
    }

    const shareMap = new Map<
      string,
      { can_view: boolean; can_download: boolean }
    >();
    for (const row of (shareRows ?? []) as {
      document_id: string;
      can_view: boolean;
      can_download: boolean;
    }[]) {
      shareMap.set(row.document_id, {
        can_view: Boolean(row.can_view),
        can_download: Boolean(row.can_view && row.can_download),
      });
    }
    const sharedIds = Array.from(shareMap.keys());

    if (scope === "shared" && sharedIds.length === 0) {
      return { documents: [], total: 0 };
    }

    let query = this.admin
      .from("documents")
      .select("*", { count: "exact" });

    if (scope === "owned") {
      query = query.eq("owner_id", actor.id);
    } else if (scope === "shared") {
      query = query.in("id", sharedIds);
    } else if (actor.role !== "admin") {
      if (sharedIds.length > 0) {
        query = query.or(`owner_id.eq.${actor.id},id.in.(${sharedIds.join(",")})`);
      } else {
        query = query.eq("owner_id", actor.id);
      }
    }

    const safeQ = sanitizePostgrestLike(q);
    if (safeQ) {
      query = query.or(
        `title.ilike.%${safeQ}%,description.ilike.%${safeQ}%,file_name.ilike.%${safeQ}%`
      );
    }

    if (mimeType) {
      if (mimeType.endsWith("/*")) {
        const prefix = mimeType.slice(0, -1);
        query = query.ilike("mime_type", `${prefix}%`);
      } else {
        query = query.eq("mime_type", mimeType);
      }
    }

    if (tag) {
      query = query.contains("tags", [tag]);
    }

    const { data, error, count } = await query
      .order("created_at", { ascending: false })
      .range(offset, offset + limit - 1);

    if (error) {
      throw new AppError(500, `Failed to list documents: ${error.message}`);
    }

    const docs = (data ?? []) as DocumentRecord[];
    if (docs.length === 0) {
      return { documents: [], total: count ?? 0 };
    }

    const ownerIds = Array.from(new Set(docs.map((d) => d.owner_id)));
    const { data: owners } = await this.admin
      .from("profiles")
      .select("id, full_name, email")
      .in("id", ownerIds);

    const ownerMap = new Map<string, { full_name: string; email: string }>();
    for (const o of (owners ?? []) as { id: string; full_name: string; email: string }[]) {
      ownerMap.set(o.id, { full_name: o.full_name, email: o.email });
    }

    const managedDocIds = docs
      .filter((d) => d.owner_id === actor.id || actor.role === "admin")
      .map((d) => d.id);

    const shareCountMap = new Map<string, number>();
    if (managedDocIds.length > 0) {
      const { data: shareCounts } = await this.admin
        .from("document_shares")
        .select("document_id")
        .in("document_id", managedDocIds);
      for (const sc of (shareCounts ?? []) as { document_id: string }[]) {
        shareCountMap.set(
          sc.document_id,
          (shareCountMap.get(sc.document_id) ?? 0) + 1
        );
      }
    }

    const enriched: DocumentWithAccess[] = docs.map((doc) => {
      const owner = ownerMap.get(doc.owner_id);
      const accessLevel: "owner" | "admin" | "viewer" =
        doc.owner_id === actor.id
          ? "owner"
          : actor.role === "admin"
          ? "admin"
          : "viewer";

      const sharePerms = shareMap.get(doc.id);
      const canView =
        accessLevel === "owner" || accessLevel === "admin"
          ? true
          : Boolean(sharePerms?.can_view);
      const canDownload =
        accessLevel === "owner" || accessLevel === "admin"
          ? true
          : Boolean(sharePerms?.can_view && sharePerms?.can_download);

      return {
        ...doc,
        owner_name: owner?.full_name ?? null,
        owner_email: owner?.email ?? null,
        access_level: accessLevel,
        can_view: canView,
        can_download: canDownload,
        share_count:
          accessLevel === "owner" || accessLevel === "admin"
            ? shareCountMap.get(doc.id) ?? 0
            : undefined,
      };
    });

    return { documents: enriched, total: count ?? enriched.length };
  }

  async insertDocument(
    doc: Omit<DocumentRecord, "created_at" | "updated_at">
  ): Promise<DocumentRecord> {
    const { data, error } = await this.admin
      .from("documents")
      .insert(doc as never)
      .select("*")
      .single();

    if (error || !data) {
      throw new AppError(
        500,
        `Failed to save document metadata: ${error?.message ?? "Unknown error"}`
      );
    }
    return data as DocumentRecord;
  }

  async updateDocument(
    id: string,
    patch: Partial<Pick<DocumentRecord, "title" | "description" | "tags">>
  ): Promise<DocumentRecord> {
    const { data, error } = await this.admin
      .from("documents")
      .update(patch as never)
      .eq("id", id)
      .select("*")
      .single();

    if (error || !data) {
      throw new AppError(
        500,
        `Failed to update document: ${error?.message ?? "Unknown error"}`
      );
    }
    return data as DocumentRecord;
  }

  async deleteDocument(id: string): Promise<void> {
    const { error } = await this.admin.from("documents").delete().eq("id", id);
    if (error) {
      throw new AppError(500, `Failed to delete document: ${error.message}`);
    }
  }

  async listShares(documentId: string): Promise<DocumentShareRecord[]> {
    const { data, error } = await this.admin
      .from("document_shares")
      .select("*")
      .eq("document_id", documentId)
      .order("created_at", { ascending: false });

    if (error) {
      throw new AppError(500, `Failed to list shares: ${error.message}`);
    }

    const shares = (data ?? []) as DocumentShareRecord[];
    if (shares.length === 0) return [];

    const recipientIds = Array.from(
      new Set(shares.map((s) => s.shared_with_user_id))
    );
    const { data: profiles } = await this.admin
      .from("profiles")
      .select("id, email, full_name, role, is_active")
      .in("id", recipientIds);

    const profileMap = new Map<string, DocumentShareRecord["recipient"]>();
    for (const p of (profiles ?? []) as NonNullable<
      DocumentShareRecord["recipient"]
    >[]) {
      profileMap.set(p.id, p);
    }

    return shares.map((s) => ({
      ...s,
      recipient: profileMap.get(s.shared_with_user_id) ?? null,
    }));
  }

  async upsertShare(params: {
    documentId: string;
    recipientUserId: string;
    sharedByUserId: string;
    canView: boolean;
    canDownload: boolean;
  }): Promise<DocumentShareRecord> {
    const { data, error } = await this.admin
      .from("document_shares")
      .upsert(
        {
          document_id: params.documentId,
          shared_with_user_id: params.recipientUserId,
          shared_by_user_id: params.sharedByUserId,
          permission: "viewer",
          can_view: params.canView === true,
          can_download: params.canDownload === true,
        } as never,
        { onConflict: "document_id,shared_with_user_id" }
      )
      .select("*")
      .single();

    if (error || !data) {
      throw new AppError(
        500,
        `Failed to grant document share: ${error?.message ?? "Unknown error"}`
      );
    }

    const recipient = await this.getProfileById(params.recipientUserId);
    return {
      ...(data as DocumentShareRecord),
      recipient: recipient
        ? {
            id: recipient.id,
            email: recipient.email,
            full_name: recipient.full_name,
            role: recipient.role,
            is_active: recipient.is_active,
          }
        : null,
    };
  }

  async updateSharePermissions(params: {
    documentId: string;
    recipientUserId: string;
    canView: boolean;
    canDownload: boolean;
  }): Promise<DocumentShareRecord | null> {
    const { data, error } = await this.admin
      .from("document_shares")
      .update({
        can_view: params.canView === true,
        can_download: params.canDownload === true,
      } as never)
      .eq("document_id", params.documentId)
      .eq("shared_with_user_id", params.recipientUserId)
      .select("*")
      .maybeSingle();

    if (error) {
      throw new AppError(
        500,
        `Failed to update share permissions: ${error.message}`
      );
    }
    if (!data) return null;

    const recipient = await this.getProfileById(params.recipientUserId);
    return {
      ...(data as DocumentShareRecord),
      recipient: recipient
        ? {
            id: recipient.id,
            email: recipient.email,
            full_name: recipient.full_name,
            role: recipient.role,
            is_active: recipient.is_active,
          }
        : null,
    };
  }

  async deleteShare(
    documentId: string,
    recipientUserId: string
  ): Promise<boolean> {
    const { data, error } = await this.admin
      .from("document_shares")
      .delete()
      .eq("document_id", documentId)
      .eq("shared_with_user_id", recipientUserId)
      .select("id");

    if (error) {
      throw new AppError(500, `Failed to revoke share: ${error.message}`);
    }
    return Array.isArray(data) && data.length > 0;
  }

  async uploadBinary(
    path: string,
    data: Uint8Array,
    mimeType: string
  ): Promise<void> {
    const { error } = await this.admin.storage
      .from(BUCKET_NAME)
      .upload(path, data, {
        contentType: mimeType,
        upsert: false,
      });

    if (error) {
      throw new AppError(
        500,
        `Failed to upload file to private storage: ${error.message}`
      );
    }
  }

  async downloadBinary(path: string): Promise<Uint8Array> {
    // Generate a 15-second short-lived signed URL ONLY after server authorization
    // and stream bytes through the server so signed URLs are never leaked or reused.
    const { data: signedData, error: signedError } = await this.admin.storage
      .from(BUCKET_NAME)
      .createSignedUrl(path, 15);

    if (signedError || !signedData?.signedUrl) {
      throw new AppError(
        404,
        `Document binary not found in private storage`,
        "STORAGE_OBJECT_MISSING"
      );
    }

    const res = await fetch(signedData.signedUrl, { cache: "no-store" });
    if (!res.ok) {
      throw new AppError(
        404,
        `Document binary not found in private storage`,
        "STORAGE_OBJECT_MISSING"
      );
    }

    const arrayBuf = await res.arrayBuffer();
    return new Uint8Array(arrayBuf);
  }

  async deleteBinary(path: string): Promise<void> {
    const { error } = await this.admin.storage
      .from(BUCKET_NAME)
      .remove([path]);

    if (error) {
      throw new AppError(
        500,
        `Failed to remove file from private storage: ${error.message}`
      );
    }
  }

  async audit(event: Parameters<DocumentStore["audit"]>[0]) {
    return recordAuditEvent(event);
  }
}

export function getDocumentStore(): DocumentStore {
  return new SupabaseDocumentStore();
}
