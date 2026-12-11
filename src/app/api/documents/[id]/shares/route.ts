import { handleApiError, jsonNoStore } from "@/lib/http";
import { extractRequestAuditContext } from "@/lib/security/audit";
import {
  grantDocumentShare,
  listDocumentShares,
  revokeDocumentShare,
  updateDocumentSharePermissions,
} from "@/lib/security/documents-service";
import { requireAuthenticatedContext } from "@/lib/security/session.server";
import { getDocumentStore } from "@/lib/security/supabase-document-store.server";
import {
  revokeShareSchema,
  shareDocumentSchema,
  updateSharePermissionsSchema,
  uuidSchema,
} from "@/lib/validation";

export async function GET(
  _request: Request,
  context: { params: Promise<{ id: string }> }
) {
  try {
    const ctx = await requireAuthenticatedContext();
    const { id } = await context.params;
    const documentId = uuidSchema.parse(id);

    const store = getDocumentStore();
    const shares = await listDocumentShares(store, ctx.profile, documentId);
    return jsonNoStore({ shares });
  } catch (err) {
    return handleApiError(err);
  }
}

export async function POST(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  try {
    const ctx = await requireAuthenticatedContext();
    const auditCtx = extractRequestAuditContext(request);
    const { id } = await context.params;
    const documentId = uuidSchema.parse(id);

    const body = shareDocumentSchema.parse(await request.json());
    const store = getDocumentStore();
    const share = await grantDocumentShare(
      store,
      ctx.profile,
      documentId,
      {
        recipientEmail: body.recipientEmail,
        recipientUserId: body.recipientUserId,
        canView: body.canView,
        canDownload: body.canDownload,
      },
      auditCtx
    );

    return jsonNoStore({ share }, 201);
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

    const body = updateSharePermissionsSchema.parse(await request.json());
    const store = getDocumentStore();
    const share = await updateDocumentSharePermissions(
      store,
      ctx.profile,
      documentId,
      body.userId,
      {
        canView: body.canView,
        canDownload: body.canDownload,
      },
      auditCtx
    );

    return jsonNoStore({ share });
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

    const { searchParams } = new URL(request.url);
    const queryUserId = searchParams.get("userId");
    let rawUserId = queryUserId;

    if (!rawUserId) {
      const body = await request.json().catch(() => ({}));
      rawUserId = body?.userId ?? null;
    }

    const { userId } = revokeShareSchema.parse({ userId: rawUserId });
    const store = getDocumentStore();
    await revokeDocumentShare(store, ctx.profile, documentId, userId, auditCtx);

    return jsonNoStore({ ok: true });
  } catch (err) {
    return handleApiError(err);
  }
}
