import { beforeEach, describe, expect, it, vi } from "vitest";
import { AppError } from "@/lib/http";
import type { UserProfile } from "@/lib/types";
import { InMemoryDocumentStore } from "./helpers/in-memory-store";

const mockRequireAuthenticatedContext = vi.fn();
const mockGetDocumentStore = vi.fn();
const mockRecordAuditEvent = vi.fn();
const mockCreateSupabaseAdminClient = vi.fn();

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

vi.mock("@/lib/supabase/admin", () => ({
  createSupabaseAdminClient: () => mockCreateSupabaseAdminClient(),
}));

import { GET as adminUsersGet } from "@/app/api/admin/users/route";
import { GET as verifyAuditGet } from "@/app/api/audit-logs/verify/route";
import { GET as docContentGet } from "@/app/api/documents/[id]/content/route";
import {
  DELETE as docDelete,
  GET as docGet,
} from "@/app/api/documents/[id]/route";
import {
  DELETE as shareDelete,
  POST as sharePost,
} from "@/app/api/documents/[id]/shares/route";
import { POST as docsPost } from "@/app/api/documents/route";
import { PATCH as profilePatch } from "@/app/api/profile/route";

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

const VIEWER = makeProfile({
  id: "44444444-4444-4444-8444-444444444444",
  email: "viewer@vault.test",
  role: "viewer",
});

const ADMIN = makeProfile({
  id: "11111111-1111-4111-8111-111111111111",
  email: "admin@vault.test",
  role: "admin",
});

describe("API Route Handlers Security & Cache Headers", () => {
  let store: InMemoryDocumentStore;

  beforeEach(() => {
    vi.clearAllMocks();
    store = new InMemoryDocumentStore();
    store.seedProfile(OWNER);
    store.seedProfile(VIEWER);
    store.seedProfile(ADMIN);
    mockGetDocumentStore.mockReturnValue(store);
    mockRecordAuditEvent.mockResolvedValue(null);
  });

  it("Returns 401 when unauthenticated on protected routes", async () => {
    mockRequireAuthenticatedContext.mockRejectedValue(
      new AppError(401, "Authentication required", "UNAUTHENTICATED")
    );

    const res = await docGet(new Request("http://localhost/api/documents/1"), {
      params: Promise.resolve({ id: "22222222-2222-4222-8222-222222222222" }),
    });
    expect(res.status).toBe(401);
  });

  it("Rejects invalid UUID route parameters with 400", async () => {
    mockRequireAuthenticatedContext.mockResolvedValue({
      userId: OWNER.id,
      email: OWNER.email,
      profile: OWNER,
    });

    const res = await docGet(new Request("http://localhost/api/documents/bad"), {
      params: Promise.resolve({ id: "not-a-uuid" }),
    });
    expect(res.status).toBe(400);
  });

  it("Enforces G2 immediate revocation and no-store headers on /api/documents/[id]/content", async () => {
    // 1. Owner uploads a file via POST /api/documents
    mockRequireAuthenticatedContext.mockResolvedValue({
      userId: OWNER.id,
      email: OWNER.email,
      profile: OWNER,
    });

    const form = new FormData();
    form.set("title", "Confidential Memo");
    form.set("description", "Secret");
    form.set("tags", "internal");
    form.set(
      "file",
      new File(["Top secret memo"], "memo.txt", { type: "text/plain" })
    );

    const uploadRes = await docsPost(
      new Request("http://localhost/api/documents", {
        method: "POST",
        body: form,
      })
    );
    expect(uploadRes.status).toBe(201);
    const { document } = await uploadRes.json();

    // 2. Owner shares with VIEWER (explicit View + Download Allow)
    const shareRes = await sharePost(
      new Request(`http://localhost/api/documents/${document.id}/shares`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          recipientUserId: VIEWER.id,
          canView: true,
          canDownload: true,
        }),
      }),
      { params: Promise.resolve({ id: document.id }) }
    );
    expect(shareRes.status).toBe(201);

    // 3. VIEWER streams content and receives strict no-store headers
    mockRequireAuthenticatedContext.mockResolvedValue({
      userId: VIEWER.id,
      email: VIEWER.email,
      profile: VIEWER,
    });
    const contentBefore = await docContentGet(
      new Request(
        `http://localhost/api/documents/${document.id}/content?mode=inline`
      ),
      { params: Promise.resolve({ id: document.id }) }
    );
    expect(contentBefore.status).toBe(200);
    expect(contentBefore.headers.get("Cache-Control")).toContain("no-store");
    expect(contentBefore.headers.get("X-Content-Type-Options")).toBe("nosniff");
    expect(await contentBefore.text()).toBe("Top secret memo");

    // 4. VIEWER cannot delete or share the document (G4)
    const viewerDeleteRes = await docDelete(
      new Request(`http://localhost/api/documents/${document.id}`, {
        method: "DELETE",
      }),
      { params: Promise.resolve({ id: document.id }) }
    );
    expect(viewerDeleteRes.status).toBe(403);

    // 5. OWNER revokes VIEWER access
    mockRequireAuthenticatedContext.mockResolvedValue({
      userId: OWNER.id,
      email: OWNER.email,
      profile: OWNER,
    });
    const revokeRes = await shareDelete(
      new Request(
        `http://localhost/api/documents/${document.id}/shares?userId=${VIEWER.id}`,
        { method: "DELETE" }
      ),
      { params: Promise.resolve({ id: document.id }) }
    );
    expect(revokeRes.status).toBe(200);

    // 6. VIEWER immediately receives 403 on /content (G2)
    mockRequireAuthenticatedContext.mockResolvedValue({
      userId: VIEWER.id,
      email: VIEWER.email,
      profile: VIEWER,
    });
    const contentAfter = await docContentGet(
      new Request(
        `http://localhost/api/documents/${document.id}/content?mode=inline`
      ),
      { params: Promise.resolve({ id: document.id }) }
    );
    expect(contentAfter.status).toBe(403);
  });

  it("Blocks non-admins from admin user list and audit chain verification", async () => {
    mockRequireAuthenticatedContext.mockResolvedValue({
      userId: OWNER.id,
      email: OWNER.email,
      profile: OWNER,
    });

    const usersRes = await adminUsersGet(
      new Request("http://localhost/api/admin/users")
    );
    expect(usersRes.status).toBe(403);

    const verifyRes = await verifyAuditGet(
      new Request("http://localhost/api/audit-logs/verify")
    );
    expect(verifyRes.status).toBe(403);
  });

  it("Allows admins to verify audit chain via /api/audit-logs/verify", async () => {
    mockRequireAuthenticatedContext.mockResolvedValue({
      userId: ADMIN.id,
      email: ADMIN.email,
      profile: ADMIN,
    });

    mockCreateSupabaseAdminClient.mockReturnValue({
      rpc: vi.fn().mockResolvedValue({
        data: [
          {
            is_valid: true,
            total_rows: 10,
            checked_rows: 10,
            first_broken_seq: null,
            failure_reason: null,
          },
        ],
        error: null,
      }),
    });

    const verifyRes = await verifyAuditGet(
      new Request("http://localhost/api/audit-logs/verify")
    );
    expect(verifyRes.status).toBe(200);
    const json = await verifyRes.json();
    expect(json.verification.is_valid).toBe(true);
  });

  it("Blocks role escalation on PATCH /api/profile", async () => {
    mockRequireAuthenticatedContext.mockResolvedValue({
      userId: OWNER.id,
      email: OWNER.email,
      profile: OWNER,
    });

    const res = await profilePatch(
      new Request("http://localhost/api/profile", {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ fullName: "Hacker", role: "admin" }),
      })
    );
    expect(res.status).toBe(400);
  });
});
