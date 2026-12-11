import { handleApiError, jsonNoStore } from "@/lib/http";
import { extractRequestAuditContext } from "@/lib/security/audit";
import {
  deleteDocument,
  getDocumentForUser,
  updateDocumentMetadata,
} from "@/lib/security/documents-service";
import { requireAuthenticatedContext } from "@/lib/security/session.server";
import { getDocumentStore } from "@/lib/security/supabase-document-store.server";
import { updateDocumentSchema, uuidSchema } from "@/lib/validation";

export async function GET(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  try {
    const ctx = await requireAuthenticatedContext();
    const auditCtx = extractRequestAuditContext(request);
    const { id } = await context.params;
    const documentId = uuidSchema.parse(id);

    const store = getDocumentStore();
    const document = await getDocumentForUser(
      store,
      ctx.profile,
      documentId,
      auditCtx
    );
    return jsonNoStore({ document });
  } catch (err) {
    return handleApiError(err);
  }
}

export async function PATCH(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  try {
    const ctx = await requireAuthenticatedContext();
    const auditCtx = extractRequestAuditContext(request);
    const { id } = await context.params;
    const documentId = uuidSchema.parse(id);

    const body = updateDocumentSchema.parse(await request.json());
    const store = getDocumentStore();
    const document = await updateDocumentMetadata(
      store,
      ctx.profile,
      documentId,
      body,
      auditCtx
    );

    return jsonNoStore({ document });
  } catch (err) {
    return handleApiError(err);
  }
}

export async function DELETE(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  try {
    const ctx = await requireAuthenticatedContext();
    const auditCtx = extractRequestAuditContext(request);
    const { id } = await context.params;
    const documentId = uuidSchema.parse(id);

    const store = getDocumentStore();
    await deleteDocument(store, ctx.profile, documentId, auditCtx);
    return jsonNoStore({ ok: true });
  } catch (err) {
    return handleApiError(err);
  }
}
