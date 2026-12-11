import { AppError, handleApiError, jsonNoStore } from "@/lib/http";
import { extractRequestAuditContext } from "@/lib/security/audit";
import {
  listAccessibleDocuments,
  uploadDocument,
} from "@/lib/security/documents-service";
import { requireAuthenticatedContext } from "@/lib/security/session.server";
import { getDocumentStore } from "@/lib/security/supabase-document-store.server";
import {
  documentFilterSchema,
  parseTagsInput,
  uploadDocumentSchema,
} from "@/lib/validation";

export async function GET(request: Request) {
  try {
    const ctx = await requireAuthenticatedContext();
    const { searchParams } = new URL(request.url);
    const filter = documentFilterSchema.parse({
      q: searchParams.get("q") ?? "",
      scope: searchParams.get("scope") ?? "all",
      mimeType: searchParams.get("mimeType") ?? "",
      tag: searchParams.get("tag") ?? "",
      limit: searchParams.get("limit") ?? 50,
      offset: searchParams.get("offset") ?? 0,
    });

    const store = getDocumentStore();
    const result = await listAccessibleDocuments(store, ctx.profile, filter);
    return jsonNoStore(result);
  } catch (err) {
    return handleApiError(err);
  }
}

export async function POST(request: Request) {
  try {
    const ctx = await requireAuthenticatedContext();
    const auditCtx = extractRequestAuditContext(request);
    const formData = await request.formData();

    const fileEntry = formData.get("file");
    if (!(fileEntry instanceof File)) {
      throw new AppError(400, "A file must be attached for upload", "FILE_REQUIRED");
    }

    const rawTags = formData.get("tags");
    const parsedTags =
      typeof rawTags === "string" ? parseTagsInput(rawTags) : [];

    const parsedMeta = uploadDocumentSchema.parse({
      title: String(formData.get("title") ?? ""),
      description: String(formData.get("description") ?? ""),
      tags: parsedTags,
    });

    const arrayBuffer = await fileEntry.arrayBuffer();
    const bytes = new Uint8Array(arrayBuffer);

    const store = getDocumentStore();
    const doc = await uploadDocument(
      store,
      ctx.profile,
      {
        title: parsedMeta.title,
        description: parsedMeta.description,
        tags: parsedMeta.tags,
        file: {
          name: fileEntry.name,
          size: fileEntry.size,
          type: fileEntry.type,
          bytes,
        },
      },
      auditCtx
    );

    return jsonNoStore({ document: doc }, 201);
  } catch (err) {
    return handleApiError(err);
  }
}
