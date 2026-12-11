import { z } from "zod";

export const MAX_FILE_SIZE_BYTES = 26_214_400; // 25 MB

export const ALLOWED_MIME_TYPES = [
  "application/pdf",
  "text/plain",
  "text/csv",
  "text/markdown",
  "application/json",
  "image/png",
  "image/jpeg",
  "image/webp",
  "application/msword",
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  "application/vnd.openxmlformats-officedocument.presentationml.presentation",
] as const;

export const ALLOWED_MIME_SET = new Set<string>(ALLOWED_MIME_TYPES);

export const uuidSchema = z.string().uuid("Invalid identifier format");

export const userRoleSchema = z.enum(["admin", "owner", "viewer"]);

export const registerSchema = z.object({
  fullName: z
    .string()
    .trim()
    .min(2, "Full name must be at least 2 characters")
    .max(120, "Full name must be 120 characters or fewer"),
  email: z.string().trim().email("Valid email is required").toLowerCase(),
  password: z
    .string()
    .min(8, "Password must be at least 8 characters")
    .max(128, "Password must be 128 characters or fewer"),
});

export const loginSchema = z.object({
  email: z.string().trim().email("Valid email is required").toLowerCase(),
  password: z.string().min(1, "Password is required").max(128),
});

export const tagsSchema = z
  .array(
    z
      .string()
      .trim()
      .min(1)
      .max(32)
      .regex(/^[a-zA-Z0-9_-]+$/, "Tags may only use letters, numbers, - and _")
  )
  .max(10, "Maximum 10 tags allowed")
  .default([]);

export const uploadDocumentSchema = z.object({
  title: z
    .string()
    .trim()
    .min(1, "Document title is required")
    .max(200, "Title must be 200 characters or fewer"),
  description: z
    .string()
    .trim()
    .max(2000, "Description must be 2000 characters or fewer")
    .default(""),
  tags: tagsSchema,
});

export const updateDocumentSchema = z
  .object({
    title: z.string().trim().min(1).max(200).optional(),
    description: z.string().trim().max(2000).optional(),
    tags: tagsSchema.optional(),
  })
  .refine(
    (data) =>
      data.title !== undefined ||
      data.description !== undefined ||
      data.tags !== undefined,
    { message: "At least one field must be provided for update" }
  );

export const shareDocumentSchema = z
  .object({
    recipientEmail: z.string().trim().email("Valid email is required").toLowerCase().optional(),
    recipientUserId: uuidSchema.optional(),
    permission: z.literal("viewer").default("viewer"),
    canView: z.boolean().default(false),
    canDownload: z.boolean().default(false),
  })
  .refine((d) => Boolean(d.recipientEmail || d.recipientUserId), {
    message: "Either recipientEmail or recipientUserId is required",
  });

export const updateSharePermissionsSchema = z.object({
  userId: uuidSchema,
  canView: z.boolean(),
  canDownload: z.boolean(),
});

export const revokeShareSchema = z.object({
  userId: uuidSchema,
});

export const updateProfileSchema = z
  .object({
    fullName: z
      .string()
      .trim()
      .min(2, "Full name must be at least 2 characters")
      .max(120, "Full name must be 120 characters or fewer"),
  })
  .strict(); // Reject unexpected fields such as role or is_active

export const adminUpdateUserSchema = z
  .object({
    role: userRoleSchema.optional(),
    isActive: z.boolean().optional(),
  })
  .strict()
  .refine((d) => d.role !== undefined || d.isActive !== undefined, {
    message: "Provide role or isActive to update",
  });

export const documentFilterSchema = z.object({
  q: z.string().trim().max(120).optional().default(""),
  scope: z.enum(["all", "owned", "shared"]).optional().default("all"),
  mimeType: z.string().trim().max(150).optional().default(""),
  tag: z.string().trim().max(32).optional().default(""),
  limit: z.coerce.number().int().min(1).max(100).optional().default(50),
  offset: z.coerce.number().int().min(0).max(10000).optional().default(0),
});

export const auditFilterSchema = z.object({
  action: z.string().trim().max(100).optional().default(""),
  status: z.enum(["all", "success", "denied", "error"]).optional().default("all"),
  limit: z.coerce.number().int().min(1).max(200).optional().default(50),
  offset: z.coerce.number().int().min(0).max(10000).optional().default(0),
});

/**
 * Sanitizes an uploaded filename to prevent path traversal, null bytes,
 * control characters, and unsafe storage keys.
 */
export function sanitizeFileName(rawName: string): string {
  const base = rawName.split(/[/\\]/).pop() ?? "document";
  const cleaned = base
    .replace(/[\x00-\x1f\x7f]/g, "")
    .replace(/[^a-zA-Z0-9._-]/g, "_")
    .replace(/\.{2,}/g, ".")
    .replace(/^\.+/, "");

  if (!cleaned || cleaned === ".") {
    return "document.bin";
  }
  return cleaned.slice(0, 180);
}

/**
 * Validates file metadata and prevents empty/oversized or disallowed MIME uploads.
 */
export function validateUploadFile(file: {
  name: string;
  size: number;
  type: string;
}): { ok: true; sanitizedName: string; mimeType: string } | { ok: false; error: string } {
  if (!file || typeof file.size !== "number" || file.size <= 0) {
    return { ok: false, error: "Uploaded file is empty" };
  }
  if (file.size > MAX_FILE_SIZE_BYTES) {
    return {
      ok: false,
      error: `File size exceeds maximum allowed limit of ${MAX_FILE_SIZE_BYTES / (1024 * 1024)} MB`,
    };
  }

  const mimeType = (file.type || "").toLowerCase().trim();
  if (!ALLOWED_MIME_SET.has(mimeType)) {
    return {
      ok: false,
      error: `Unsupported file type "${mimeType || "unknown"}". Allowed types: PDF, TXT, CSV, MD, JSON, PNG, JPEG, WEBP, DOC/DOCX, XLSX, PPTX.`,
    };
  }

  const sanitizedName = sanitizeFileName(file.name);
  return { ok: true, sanitizedName, mimeType };
}

export function parseTagsInput(raw: string | null | undefined): string[] {
  if (!raw) return [];
  const items = raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return Array.from(new Set(items)).slice(0, 10);
}
