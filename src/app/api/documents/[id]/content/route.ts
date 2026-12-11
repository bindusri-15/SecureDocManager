import { handleApiError } from "@/lib/http";
import { extractRequestAuditContext } from "@/lib/security/audit";
import { streamDocumentContent } from "@/lib/security/documents-service";
import { requireAuthenticatedContext } from "@/lib/security/session.server";
import { getDocumentStore } from "@/lib/security/supabase-document-store.server";
import { uuidSchema } from "@/lib/validation";

export async function GET(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  try {
    const ctx = await requireAuthenticatedContext();
    const auditCtx = extractRequestAuditContext(request);
    const { id } = await context.params;
    const documentId = uuidSchema.parse(id);

    const { searchParams } = new URL(request.url);
    const mode =
      searchParams.get("mode") === "inline" ? "inline" : "attachment";

    const store = getDocumentStore();
    const result = await streamDocumentContent(
      store,
      ctx.profile,
      documentId,
      mode,
      auditCtx
    );

    const safeHeaderFileName = result.fileName.replace(/["\\\r\n]/g, "_");
    const bodyBytes = new Uint8Array(result.bytes);

    return new Response(bodyBytes, {
      status: 200,
      headers: {
        "Content-Type": result.mimeType,
        "Content-Length": String(bodyBytes.byteLength),
        "Content-Disposition": `${result.mode}; filename="${safeHeaderFileName}"`,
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
