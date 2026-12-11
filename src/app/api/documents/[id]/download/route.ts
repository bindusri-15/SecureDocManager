import { handleApiError } from "@/lib/http";
import { extractRequestAuditContext } from "@/lib/security/audit";
import { streamDocumentContent } from "@/lib/security/documents-service";
import { requireAuthenticatedContext } from "@/lib/security/session.server";
import { getDocumentStore } from "@/lib/security/supabase-document-store.server";
import { uuidSchema } from "@/lib/validation";

/**
 * Dedicated server-authorized download endpoint.
 * Enforces live View AND Download permissions (`can_view && can_download`)
 * before generating a short-lived signed URL and streaming bytes.
 */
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
    const result = await streamDocumentContent(
      store,
      ctx.profile,
      documentId,
      "attachment",
      auditCtx
    );

    const safeHeaderFileName = result.fileName.replace(/["\\\r\n]/g, "_");
    const bodyBytes = new Uint8Array(result.bytes);

    return new Response(bodyBytes, {
      status: 200,
      headers: {
        "Content-Type": result.mimeType,
        "Content-Length": String(bodyBytes.byteLength),
        "Content-Disposition": `attachment; filename="${safeHeaderFileName}"`,
        "Cache-Control":
          "private, no-store, no-cache, must-revalidate, max-age=0",
        Pragma: "no-cache",
        Expires: "0",
        "X-Content-Type-Options": "nosniff",
      },
    });
  } catch (err) {
    return handleApiError(err);
  }
}
