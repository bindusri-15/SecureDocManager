import { beforeEach, describe, expect, it, vi } from "vitest";
import { AppError } from "@/lib/http";
import type { UserProfile } from "@/lib/types";
import { shareDocumentSchema } from "@/lib/validation";
import { InMemoryDocumentStore } from "./helpers/in-memory-store";

const mockRequireAuthenticatedContext = vi.fn();
const mockGetDocumentStore = vi.fn();
const mockRecordAuditEvent = vi.fn();

vi.mock("@/lib/security/session.server", () => ({
  requireAuthenticatedContext: () => mockRequireAuthenticatedContext(),
  getOptionalAuthenticatedContext: vi.fn(),
}));

vi.mock("@/lib/security/supabase-document-store.server", () => ({
  getDocumentStore: () => mockGetDocumentStore(),
}));

vi.mock("@/lib/security/audit.server", () => ({
  recordAuditEvent: (evt: unknown) => mockRecordAuditEvent(evt),
}));

import { GET as docContentGet } from "@/app/api/documents/[id]/content/route";
import { GET as docDownloadGet } from "@/app/api/documents/[id]/download/route";
import { GET as docMetaGet } from "@/app/api/documents/[id]/route";
import {
  DELETE as shareDelete,
  PATCH as sharePatch,
  POST as sharePost,
} from "@/app/api/documents/[id]/shares/route";
import { GET as docsListGet, POST as docsPost } from "@/app/api/documents/route";

function makeProfile(overrides: Partial<UserProfile>): UserProfile {
  const now = new Date().toISOString();
  return {
    id: overrides.id ?? "22222222-2222-4222-8222-222222222222",
    email: overrides.email ?? "owner@vault.test",
    full_name: overrides.full_name ?? "Owner User",
    role: overrides.role ?? "owner",
    is_active: overrides.is_active ?? true,
    created_at: now,
    updated_at: now,
  };
}

const OWNER = makeProfile({
  id: "22222222-2222-4222-8222-222222222222",
  email: "owner@vault.test",
  role: "owner",
});

const RECIPIENT = makeProfile({
  id: "44444444-4444-4444-8444-444444444444",
  email: "recipient@vault.test",
  role: "viewer",
});

describe("Permission-Based Document Sharing (All 7 Scenarios)", () => {
  let store: InMemoryDocumentStore;
  let documentId: string;

  beforeEach(async () => {
    vi.clearAllMocks();
    store = new InMemoryDocumentStore();
    store.seedProfile(OWNER);
    store.seedProfile(RECIPIENT);
    mockGetDocumentStore.mockReturnValue(store);
    mockRecordAuditEvent.mockResolvedValue(null);

    // Owner uploads a private document
    mockRequireAuthenticatedContext.mockResolvedValue({
      userId: OWNER.id,
      email: OWNER.email,
      profile: OWNER,
    });

    const form = new FormData();
    form.set("title", "Board Resolution");
    form.set("description", "Confidential");
    form.set("tags", "governance");
    form.set(
      "file",
      new File(["Sensitive board resolution content"], "resolution.txt", {
        type: "text/plain",
      })
    );

    const uploadRes = await docsPost(
      new Request("http://localhost/api/documents", {
        method: "POST",
        body: form,
      })
    );
    expect(uploadRes.status).toBe(201);
    const { document } = await uploadRes.json();
    documentId = document.id;
  });

  function actAs(profile: UserProfile) {
    mockRequireAuthenticatedContext.mockResolvedValue({
      userId: profile.id,
      email: profile.email,
      profile,
    });
  }

  it("Default security rule: shareDocumentSchema defaults both canView and canDownload to false", () => {
    const parsed = shareDocumentSchema.parse({
      recipientUserId: RECIPIENT.id,
    });
    expect(parsed.canView).toBe(false);
    expect(parsed.canDownload).toBe(false);
  });

  it("Scenario 1: No permission — cannot view or download (and default share denies both)", async () => {
    actAs(RECIPIENT);

    // Before any share exists
    const metaRes1 = await docMetaGet(
      new Request(`http://localhost/api/documents/${documentId}`),
      { params: Promise.resolve({ id: documentId }) }
    );
    expect(metaRes1.status).toBe(403);

    const viewRes1 = await docContentGet(
      new Request(`http://localhost/api/documents/${documentId}/content?mode=inline`),
      { params: Promise.resolve({ id: documentId }) }
    );
    expect(viewRes1.status).toBe(403);

    const dlRes1 = await docDownloadGet(
      new Request(`http://localhost/api/documents/${documentId}/download`),
      { params: Promise.resolve({ id: documentId }) }
    );
    expect(dlRes1.status).toBe(403);

    // Even if owner shares without passing flags (defaults to false / false)
    actAs(OWNER);
    const defaultShareRes = await sharePost(
      new Request(`http://localhost/api/documents/${documentId}/shares`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ recipientUserId: RECIPIENT.id }),
      }),
      { params: Promise.resolve({ id: documentId }) }
    );
    expect(defaultShareRes.status).toBe(201);

    actAs(RECIPIENT);
    const viewRes2 = await docContentGet(
      new Request(`http://localhost/api/documents/${documentId}/content?mode=inline`),
      { params: Promise.resolve({ id: documentId }) }
    );
    expect(viewRes2.status).toBe(403);

    const dlRes2 = await docDownloadGet(
      new Request(`http://localhost/api/documents/${documentId}/download`),
      { params: Promise.resolve({ id: documentId }) }
    );
    expect(dlRes2.status).toBe(403);
  });

  it("Scenario 2: View allowed, Download denied — can view, but server blocks both download endpoints", async () => {
    actAs(OWNER);
    const shareRes = await sharePost(
      new Request(`http://localhost/api/documents/${documentId}/shares`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          recipientUserId: RECIPIENT.id,
          canView: true,
          canDownload: false,
        }),
      }),
      { params: Promise.resolve({ id: documentId }) }
    );
    expect(shareRes.status).toBe(201);

    actAs(RECIPIENT);

    // Metadata returns can_view=true, can_download=false
    const metaRes = await docMetaGet(
      new Request(`http://localhost/api/documents/${documentId}`),
      { params: Promise.resolve({ id: documentId }) }
    );
    expect(metaRes.status).toBe(200);
    const metaJson = await metaRes.json();
    expect(metaJson.document.can_view).toBe(true);
    expect(metaJson.document.can_download).toBe(false);

    // Inline view succeeds
    const viewRes = await docContentGet(
      new Request(`http://localhost/api/documents/${documentId}/content?mode=inline`),
      { params: Promise.resolve({ id: documentId }) }
    );
    expect(viewRes.status).toBe(200);
    expect(await viewRes.text()).toBe("Sensitive board resolution content");

    // Both attachment content and dedicated /download endpoints MUST return 403
    const attachRes = await docContentGet(
      new Request(`http://localhost/api/documents/${documentId}/content?mode=attachment`),
      { params: Promise.resolve({ id: documentId }) }
    );
    expect(attachRes.status).toBe(403);

    const downloadRes = await docDownloadGet(
      new Request(`http://localhost/api/documents/${documentId}/download`),
      { params: Promise.resolve({ id: documentId }) }
    );
    expect(downloadRes.status).toBe(403);
  });

  it("Scenario 3: View allowed, Download allowed — can view and download", async () => {
    actAs(OWNER);
    await sharePost(
      new Request(`http://localhost/api/documents/${documentId}/shares`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          recipientUserId: RECIPIENT.id,
          canView: true,
          canDownload: true,
        }),
      }),
      { params: Promise.resolve({ id: documentId }) }
    );

    actAs(RECIPIENT);
    const viewRes = await docContentGet(
      new Request(`http://localhost/api/documents/${documentId}/content?mode=inline`),
      { params: Promise.resolve({ id: documentId }) }
    );
    expect(viewRes.status).toBe(200);

    const downloadRes = await docDownloadGet(
      new Request(`http://localhost/api/documents/${documentId}/download`),
      { params: Promise.resolve({ id: documentId }) }
    );
    expect(downloadRes.status).toBe(200);
    expect(downloadRes.headers.get("Content-Disposition")).toContain("attachment");
    expect(downloadRes.headers.get("Cache-Control")).toContain("no-store");
    expect(await downloadRes.text()).toBe("Sensitive board resolution content");
  });

  it("Scenario 4: View denied, Download allowed — MUST block download because View is denied", async () => {
    actAs(OWNER);
    await sharePost(
      new Request(`http://localhost/api/documents/${documentId}/shares`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          recipientUserId: RECIPIENT.id,
          canView: false,
          canDownload: true,
        }),
      }),
      { params: Promise.resolve({ id: documentId }) }
    );

    actAs(RECIPIENT);

    // Excluded from document listing
    const listRes = await docsListGet(
      new Request("http://localhost/api/documents?scope=shared")
    );
    const listJson = await listRes.json();
    expect(listJson.total).toBe(0);

    // View is denied
    const viewRes = await docContentGet(
      new Request(`http://localhost/api/documents/${documentId}/content?mode=inline`),
      { params: Promise.resolve({ id: documentId }) }
    );
    expect(viewRes.status).toBe(403);

    // Download MUST also be denied even though canDownload was true
    const downloadRes = await docDownloadGet(
      new Request(`http://localhost/api/documents/${documentId}/download`),
      { params: Promise.resolve({ id: documentId }) }
    );
    expect(downloadRes.status).toBe(403);

    const attachRes = await docContentGet(
      new Request(`http://localhost/api/documents/${documentId}/content?mode=attachment`),
      { params: Promise.resolve({ id: documentId }) }
    );
    expect(attachRes.status).toBe(403);
  });

  it("Scenario 5 & 6: Immediate permission changes, revocation, and copied/direct URL blocking", async () => {
    // 1. Grant View + Download
    actAs(OWNER);
    await sharePost(
      new Request(`http://localhost/api/documents/${documentId}/shares`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          recipientUserId: RECIPIENT.id,
          canView: true,
          canDownload: true,
        }),
      }),
      { params: Promise.resolve({ id: documentId }) }
    );

    actAs(RECIPIENT);
    expect(
      (
        await docDownloadGet(
          new Request(`http://localhost/api/documents/${documentId}/download`),
          { params: Promise.resolve({ id: documentId }) }
        )
      ).status
    ).toBe(200);

    // 2. Owner downgrades via PATCH to View Only (Download Denied) -> takes effect immediately
    actAs(OWNER);
    const patchRes = await sharePatch(
      new Request(`http://localhost/api/documents/${documentId}/shares`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          userId: RECIPIENT.id,
          canView: true,
          canDownload: false,
        }),
      }),
      { params: Promise.resolve({ id: documentId }) }
    );
    expect(patchRes.status).toBe(200);

    actAs(RECIPIENT);
    expect(
      (
        await docContentGet(
          new Request(`http://localhost/api/documents/${documentId}/content?mode=inline`),
          { params: Promise.resolve({ id: documentId }) }
        )
      ).status
    ).toBe(200);
    // Direct copied /download URL is immediately blocked
    expect(
      (
        await docDownloadGet(
          new Request(`http://localhost/api/documents/${documentId}/download`),
          { params: Promise.resolve({ id: documentId }) }
        )
      ).status
    ).toBe(403);

    // 3. Owner revokes completely -> all access immediately blocked
    actAs(OWNER);
    const revokeRes = await shareDelete(
      new Request(
        `http://localhost/api/documents/${documentId}/shares?userId=${RECIPIENT.id}`,
        { method: "DELETE" }
      ),
      { params: Promise.resolve({ id: documentId }) }
    );
    expect(revokeRes.status).toBe(200);

    actAs(RECIPIENT);
    expect(
      (
        await docContentGet(
          new Request(`http://localhost/api/documents/${documentId}/content?mode=inline`),
          { params: Promise.resolve({ id: documentId }) }
        )
      ).status
    ).toBe(403);
    expect(
      (
        await docDownloadGet(
          new Request(`http://localhost/api/documents/${documentId}/download`),
          { params: Promise.resolve({ id: documentId }) }
        )
      ).status
    ).toBe(403);
  });

  it("Scenario 7: Unauthenticated users cannot access private documents", async () => {
    mockRequireAuthenticatedContext.mockRejectedValue(
      new AppError(401, "Authentication required", "UNAUTHENTICATED")
    );

    const metaRes = await docMetaGet(
      new Request(`http://localhost/api/documents/${documentId}`),
      { params: Promise.resolve({ id: documentId }) }
    );
    expect(metaRes.status).toBe(401);

    const viewRes = await docContentGet(
      new Request(`http://localhost/api/documents/${documentId}/content?mode=inline`),
      { params: Promise.resolve({ id: documentId }) }
    );
    expect(viewRes.status).toBe(401);

    const dlRes = await docDownloadGet(
      new Request(`http://localhost/api/documents/${documentId}/download`),
      { params: Promise.resolve({ id: documentId }) }
    );
    expect(dlRes.status).toBe(401);
  });
});
