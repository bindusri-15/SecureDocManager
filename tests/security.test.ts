import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { AppError } from "@/lib/http";
import { verifyAuditChainRows } from "@/lib/security/audit";
import { assertAdminCanModifyTarget } from "@/lib/security/authz";
import {
  deleteDocument,
  getDocumentForUser,
  grantDocumentShare,
  listAccessibleDocuments,
  revokeDocumentShare,
  streamDocumentContent,
  updateDocumentMetadata,
  uploadDocument,
} from "@/lib/security/documents-service";
import type { UserProfile } from "@/lib/types";
import {
  MAX_FILE_SIZE_BYTES,
  sanitizeFileName,
  updateProfileSchema,
  validateUploadFile,
} from "@/lib/validation";
import { InMemoryDocumentStore } from "./helpers/in-memory-store";

function makeProfile(overrides: Partial<UserProfile>): UserProfile {
  const now = new Date().toISOString();
  return {
    id: overrides.id ?? "00000000-0000-4000-8000-000000000001",
    email: overrides.email ?? "user@example.com",
    full_name: overrides.full_name ?? "Test User",
    role: overrides.role ?? "owner",
    is_active: overrides.is_active ?? true,
    created_at: now,
    updated_at: now,
  };
}

const ADMIN = makeProfile({
  id: "11111111-1111-4111-8111-111111111111",
  email: "admin@vault.test",
  full_name: "System Admin",
  role: "admin",
});

const OWNER_A = makeProfile({
  id: "22222222-2222-4222-8222-222222222222",
  email: "owner.a@vault.test",
  full_name: "Owner Alice",
  role: "owner",
});

const OWNER_B = makeProfile({
  id: "33333333-3333-4333-8333-333333333333",
  email: "owner.b@vault.test",
  full_name: "Owner Bob",
  role: "owner",
});

const VIEWER_C = makeProfile({
  id: "44444444-4444-4444-8444-444444444444",
  email: "viewer.c@vault.test",
  full_name: "Viewer Charlie",
  role: "viewer",
});

const SUSPENDED_USER = makeProfile({
  id: "55555555-5555-4555-8555-555555555555",
  email: "suspended@vault.test",
  full_name: "Suspended User",
  role: "owner",
  is_active: false,
});

function setupStore() {
  const store = new InMemoryDocumentStore();
  store.seedProfile(ADMIN);
  store.seedProfile(OWNER_A);
  store.seedProfile(OWNER_B);
  store.seedProfile(VIEWER_C);
  store.seedProfile(SUSPENDED_USER);
  return store;
}

describe("Mandatory Security Requirements (G1, G2, G4, G5)", () => {
  it("G1: Enforces server-side authorization for every document operation", async () => {
    const store = setupStore();
    const payload = new TextEncoder().encode("Confidential financial report");

    const doc = await uploadDocument(store, OWNER_A, {
      title: "Q4 Report",
      description: "Internal financials",
      tags: ["finance"],
      file: {
        name: "q4-report.txt",
        size: payload.byteLength,
        type: "text/plain",
        bytes: payload,
      },
    });

    // Owner can read & stream
    const fetchedByOwner = await getDocumentForUser(store, OWNER_A, doc.id);
    expect(fetchedByOwner.access_level).toBe("owner");

    const streamedByOwner = await streamDocumentContent(
      store,
      OWNER_A,
      doc.id,
      "attachment"
    );
    expect(new TextDecoder().decode(streamedByOwner.bytes)).toBe(
      "Confidential financial report"
    );

    // Unrelated user (OWNER_B) is denied metadata and content access
    await expect(getDocumentForUser(store, OWNER_B, doc.id)).rejects.toMatchObject({
      statusCode: 403,
    });
    await expect(
      streamDocumentContent(store, OWNER_B, doc.id, "inline")
    ).rejects.toMatchObject({
      statusCode: 403,
    });

    // Viewer role cannot upload new documents
    await expect(
      uploadDocument(store, VIEWER_C, {
        title: "Blocked Upload",
        description: "",
        tags: [],
        file: {
          name: "note.txt",
          size: payload.byteLength,
          type: "text/plain",
          bytes: payload,
        },
      })
    ).rejects.toMatchObject({ statusCode: 403 });

    // Suspended user is blocked even from uploading
    await expect(
      uploadDocument(store, SUSPENDED_USER, {
        title: "Suspended Upload",
        description: "",
        tags: [],
        file: {
          name: "note.txt",
          size: payload.byteLength,
          type: "text/plain",
          bytes: payload,
        },
      })
    ).rejects.toMatchObject({ statusCode: 403 });

    // Denied actions must be recorded in audit logs
    const deniedActions = store.auditLogs.filter((l) => l.status === "denied");
    expect(deniedActions.length).toBeGreaterThanOrEqual(3);
  });

  it("G2: Enforces immediate permission revocation on view, download, and listing", async () => {
    const store = setupStore();
    const payload = new TextEncoder().encode("Board minutes secret");

    const doc = await uploadDocument(store, OWNER_A, {
      title: "Board Minutes",
      description: "Confidential",
      tags: ["board"],
      file: {
        name: "minutes.txt",
        size: payload.byteLength,
        type: "text/plain",
        bytes: payload,
      },
    });

    // Grant explicit view + download access to VIEWER_C
    await grantDocumentShare(store, OWNER_A, doc.id, {
      recipientUserId: VIEWER_C.id,
      canView: true,
      canDownload: true,
    });

    // Viewer can immediately list, view metadata, and download content
    const sharedListBefore = await listAccessibleDocuments(store, VIEWER_C, {
      q: "",
      scope: "shared",
      mimeType: "",
      tag: "",
      limit: 50,
      offset: 0,
    });
    expect(sharedListBefore.total).toBe(1);

    const viewBefore = await getDocumentForUser(store, VIEWER_C, doc.id);
    expect(viewBefore.access_level).toBe("viewer");

    const downloadBefore = await streamDocumentContent(
      store,
      VIEWER_C,
      doc.id,
      "attachment"
    );
    expect(downloadBefore.bytes.byteLength).toBe(payload.byteLength);

    // Revoke permission
    await revokeDocumentShare(store, OWNER_A, doc.id, VIEWER_C.id);

    // Revoked user MUST lose access immediately on next request
    await expect(getDocumentForUser(store, VIEWER_C, doc.id)).rejects.toThrowError(
      AppError
    );
    await expect(getDocumentForUser(store, VIEWER_C, doc.id)).rejects.toMatchObject({
      statusCode: 403,
    });
    await expect(
      streamDocumentContent(store, VIEWER_C, doc.id, "inline")
    ).rejects.toMatchObject({ statusCode: 403 });
    await expect(
      streamDocumentContent(store, VIEWER_C, doc.id, "attachment")
    ).rejects.toMatchObject({ statusCode: 403 });

    const sharedListAfter = await listAccessibleDocuments(store, VIEWER_C, {
      q: "",
      scope: "shared",
      mimeType: "",
      tag: "",
      limit: 50,
      offset: 0,
    });
    expect(sharedListAfter.total).toBe(0);
  });

  it("G4: Only document owners or authorized admins can share, revoke, update, or delete", async () => {
    const store = setupStore();
    const payload = new TextEncoder().encode("Policy v1");

    const doc = await uploadDocument(store, OWNER_A, {
      title: "Security Policy",
      description: "v1",
      tags: ["policy"],
      file: {
        name: "policy.txt",
        size: payload.byteLength,
        type: "text/plain",
        bytes: payload,
      },
    });

    // Share with VIEWER_C (view only)
    await grantDocumentShare(store, OWNER_A, doc.id, {
      recipientUserId: VIEWER_C.id,
      canView: true,
      canDownload: false,
    });

    // Shared viewer CANNOT share with OWNER_B, revoke, update metadata, or delete
    await expect(
      grantDocumentShare(store, VIEWER_C, doc.id, {
        recipientUserId: OWNER_B.id,
      })
    ).rejects.toMatchObject({ statusCode: 403 });

    await expect(
      revokeDocumentShare(store, VIEWER_C, doc.id, VIEWER_C.id)
    ).rejects.toMatchObject({ statusCode: 403 });

    await expect(
      updateDocumentMetadata(store, VIEWER_C, doc.id, { title: "Hacked Title" })
    ).rejects.toMatchObject({ statusCode: 403 });

    await expect(deleteDocument(store, VIEWER_C, doc.id)).rejects.toMatchObject({
      statusCode: 403,
    });

    // Unrelated OWNER_B also CANNOT share, revoke, or delete OWNER_A's document
    await expect(
      grantDocumentShare(store, OWNER_B, doc.id, {
        recipientUserId: VIEWER_C.id,
      })
    ).rejects.toMatchObject({ statusCode: 403 });

    await expect(
      revokeDocumentShare(store, OWNER_B, doc.id, VIEWER_C.id)
    ).rejects.toMatchObject({ statusCode: 403 });

    await expect(deleteDocument(store, OWNER_B, doc.id)).rejects.toMatchObject({
      statusCode: 403,
    });

    // Authorized Admin CAN share, revoke, and delete
    await grantDocumentShare(store, ADMIN, doc.id, {
      recipientUserId: OWNER_B.id,
    });
    await revokeDocumentShare(store, ADMIN, doc.id, OWNER_B.id);
    await deleteDocument(store, ADMIN, doc.id);

    expect(await store.getDocumentById(doc.id)).toBeNull();
  });

  it("G5: Audit logs maintain a valid SHA-256 hash chain and detect tampering or deletions", async () => {
    const store = setupStore();
    const payload = new TextEncoder().encode("Audit test content");

    const doc = await uploadDocument(store, OWNER_A, {
      title: "Audit Doc",
      description: "",
      tags: [],
      file: {
        name: "audit.txt",
        size: payload.byteLength,
        type: "text/plain",
        bytes: payload,
      },
    });
    await grantDocumentShare(store, OWNER_A, doc.id, {
      recipientUserId: VIEWER_C.id,
      canView: true,
      canDownload: false,
    });
    await streamDocumentContent(store, VIEWER_C, doc.id, "inline");
    await revokeDocumentShare(store, OWNER_A, doc.id, VIEWER_C.id);

    // 1. Untampered chain passes verification
    const validResult = verifyAuditChainRows(store.auditLogs);
    expect(validResult.is_valid).toBe(true);
    expect(validResult.total_rows).toBe(4);
    expect(validResult.first_broken_seq).toBeNull();

    // 2. Tampering with a log entry's action or status is immediately detected
    const tamperedPayloadLogs = store.auditLogs.map((l) => ({ ...l }));
    tamperedPayloadLogs[1].action = "document.tampered";
    const tamperedResult = verifyAuditChainRows(tamperedPayloadLogs);
    expect(tamperedResult.is_valid).toBe(false);
    expect(tamperedResult.first_broken_seq).toBe(2);
    expect(tamperedResult.failure_reason).toContain("Hash mismatch");

    // 3. Deleting a middle log entry causes sequence gap / broken chain detection
    const deletedRowLogs = store.auditLogs
      .filter((l) => l.seq_num !== 2)
      .map((l) => ({ ...l }));
    const gapResult = verifyAuditChainRows(deletedRowLogs);
    expect(gapResult.is_valid).toBe(false);
    expect(gapResult.first_broken_seq).toBe(3);
  });
});

describe("Input Validation, Privilege Escalation & Secret Key Safety", () => {
  it("Sanitizes filenames and blocks dangerous uploads", () => {
    expect(sanitizeFileName("../../etc/passwd")).toBe("passwd");
    expect(sanitizeFileName("..\\..\\secret\x00file.pdf")).toBe("secretfile.pdf");

    expect(
      validateUploadFile({ name: "empty.pdf", size: 0, type: "application/pdf" })
        .ok
    ).toBe(false);
    expect(
      validateUploadFile({
        name: "huge.pdf",
        size: MAX_FILE_SIZE_BYTES + 1,
        type: "application/pdf",
      }).ok
    ).toBe(false);
    expect(
      validateUploadFile({
        name: "xss.svg",
        size: 120,
        type: "image/svg+xml",
      }).ok
    ).toBe(false);
    expect(
      validateUploadFile({
        name: "payload.exe",
        size: 120,
        type: "application/x-msdownload",
      }).ok
    ).toBe(false);
    expect(
      validateUploadFile({
        name: "contract.pdf",
        size: 1024,
        type: "application/pdf",
      }).ok
    ).toBe(true);
  });

  it("Rejects role escalation in profile updates and prevents admin self-demotion", () => {
    // Strict Zod schema rejects extra `role` field on profile update
    expect(() =>
      updateProfileSchema.parse({ fullName: "Alice", role: "admin" })
    ).toThrow();
    expect(() =>
      updateProfileSchema.parse({ fullName: "Alice", is_active: false })
    ).toThrow();
    expect(updateProfileSchema.parse({ fullName: "Alice Updated" }).fullName).toBe(
      "Alice Updated"
    );

    // Admin cannot modify own role/status
    expect(() => assertAdminCanModifyTarget(ADMIN, ADMIN.id)).toThrowError(
      AppError
    );
    expect(() =>
      assertAdminCanModifyTarget(ADMIN, OWNER_A.id)
    ).not.toThrow();
  });

  it("Never references SUPABASE_SERVICE_ROLE_KEY in client-side code", () => {
    const clientFile = fs.readFileSync(
      path.resolve(process.cwd(), "src/lib/supabase/client.ts"),
      "utf8"
    );
    expect(clientFile).not.toContain("SUPABASE_SERVICE_ROLE_KEY");
    expect(clientFile).not.toContain("env.server");

    const publicEnvFile = fs.readFileSync(
      path.resolve(process.cwd(), "src/lib/env.ts"),
      "utf8"
    );
    expect(publicEnvFile).not.toContain("SUPABASE_SERVICE_ROLE_KEY");
  });
});
