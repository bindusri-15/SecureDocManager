import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import dotenv from "dotenv";
import { createClient } from "@supabase/supabase-js";

const envPath = path.resolve(process.cwd(), ".env.local");
if (!fs.existsSync(envPath)) {
  console.error("Missing .env.local — cannot run live Supabase integration tests.");
  process.exit(1);
}

dotenv.config({ path: envPath });

const url = process.env.NEXT_PUBLIC_SUPABASE_URL;
const anonKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY;
const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY;

if (!url || !anonKey || !serviceKey) {
  console.error("Incomplete Supabase environment variables in .env.local.");
  process.exit(1);
}

const admin = createClient(url, serviceKey, {
  auth: { autoRefreshToken: false, persistSession: false },
});

const runId = Date.now();
const ownerEmail = `sec-owner-${runId}@vault-test.local`;
const viewerEmail = `sec-viewer-${runId}@vault-test.local`;
const password = `VaultTest!${runId}`;

let ownerId = "";
let viewerId = "";
let docId = "";
let storagePath = "";

async function cleanup() {
  if (storagePath) {
    try {
      await admin.storage.from("documents").remove([storagePath]);
    } catch {}
  }
  if (docId) {
    try {
      await admin.from("documents").delete().eq("id", docId);
    } catch {}
  }
  if (ownerId) {
    try {
      await admin.auth.admin.deleteUser(ownerId);
    } catch {}
  }
  if (viewerId) {
    try {
      await admin.auth.admin.deleteUser(viewerId);
    } catch {}
  }
}

try {
  console.log("1. Creating live test users via Supabase Auth Admin...");
  const { data: u1, error: e1 } = await admin.auth.admin.createUser({
    email: ownerEmail,
    password,
    email_confirm: true,
    user_metadata: { full_name: "Live Test Owner" },
  });
  assert.ifError(e1);
  ownerId = u1.user.id;

  const { data: u2, error: e2 } = await admin.auth.admin.createUser({
    email: viewerEmail,
    password,
    email_confirm: true,
    user_metadata: { full_name: "Live Test Viewer" },
  });
  assert.ifError(e2);
  viewerId = u2.user.id;

  // Verify default role is 'owner'
  const { data: ownerProfile, error: profErr } = await admin
    .from("profiles")
    .select("*")
    .eq("id", ownerId)
    .single();
  assert.ifError(profErr);
  assert.equal(ownerProfile.role, "owner");
  console.log("[PASS] Profile auto-created with default role 'owner'");

  // Sign in as owner and viewer using anon client (respects RLS!)
  const ownerClient = createClient(url, anonKey, {
    auth: { autoRefreshToken: false, persistSession: false },
  });
  const viewerClient = createClient(url, anonKey, {
    auth: { autoRefreshToken: false, persistSession: false },
  });

  assert.ifError(
    (await ownerClient.auth.signInWithPassword({ email: ownerEmail, password })).error
  );
  assert.ifError(
    (await viewerClient.auth.signInWithPassword({ email: viewerEmail, password })).error
  );

  // Verify non-admin cannot escalate role to 'admin' directly via PostgREST
  const { error: escErr } = await ownerClient
    .from("profiles")
    .update({ role: "admin" })
    .eq("id", ownerId);
  assert.ok(escErr, "Non-admin role escalation must be blocked by DB trigger");
  console.log("[PASS] Non-admin role escalation blocked by PostgreSQL trigger");

  // Upload document as owner
  docId = crypto.randomUUID();
  storagePath = `${ownerId}/${docId}/live-test.txt`;
  const bytes = new TextEncoder().encode("Live Supabase RLS + Storage test");
  const { error: upErr } = await admin.storage
    .from("documents")
    .upload(storagePath, bytes, { contentType: "text/plain" });
  assert.ifError(upErr);

  const { error: docErr } = await ownerClient.from("documents").insert({
    id: docId,
    owner_id: ownerId,
    title: "Live Security Test",
    description: "Testing G1, G2, G4, G5",
    file_name: "live-test.txt",
    file_size: bytes.byteLength,
    mime_type: "text/plain",
    storage_path: storagePath,
    sha256_checksum: "0".repeat(64),
    tags: ["test"],
  });
  assert.ifError(docErr);
  console.log("[PASS] Owner uploaded private document & metadata via RLS");

  // Unshared viewer cannot read document (G1)
  const { data: deniedRead } = await viewerClient
    .from("documents")
    .select("*")
    .eq("id", docId);
  assert.equal(deniedRead?.length ?? 0, 0);
  console.log("[PASS] G1: Unshared user blocked from reading document via RLS");

  // Owner grants share with View=false, Download=true -> viewer STILL blocked by RLS (Scenario 4)
  const { error: denyViewShareErr } = await ownerClient
    .from("document_shares")
    .insert({
      document_id: docId,
      shared_with_user_id: viewerId,
      shared_by_user_id: ownerId,
      permission: "viewer",
      can_view: false,
      can_download: true,
    });
  assert.ifError(denyViewShareErr);

  const { data: viewDeniedRead } = await viewerClient
    .from("documents")
    .select("*")
    .eq("id", docId);
  assert.equal(
    viewDeniedRead?.length ?? 0,
    0,
    "Scenario 4: View denied must block document access even if can_download is true"
  );

  // Owner updates share to View=true, Download=false -> viewer can read, download helper stays false
  const { error: shareUpdateErr } = await ownerClient
    .from("document_shares")
    .update({ can_view: true, can_download: false })
    .eq("document_id", docId)
    .eq("shared_with_user_id", viewerId);
  assert.ifError(shareUpdateErr);

  const { data: sharedRead } = await viewerClient
    .from("documents")
    .select("*")
    .eq("id", docId);
  assert.equal(sharedRead?.length, 1);

  // Shared viewer CANNOT delete document (G4)
  await viewerClient.from("documents").delete().eq("id", docId);
  const { data: stillExists } = await admin
    .from("documents")
    .select("id")
    .eq("id", docId);
  assert.equal(stillExists?.length, 1);
  console.log("[PASS] G4: Shared viewer blocked from deleting document");

  // Owner revokes share -> immediate loss of access (G2)
  const { error: revErr } = await ownerClient
    .from("document_shares")
    .delete()
    .eq("document_id", docId)
    .eq("shared_with_user_id", viewerId);
  assert.ifError(revErr);

  const { data: afterRevoke } = await viewerClient
    .from("documents")
    .select("*")
    .eq("id", docId);
  assert.equal(afterRevoke?.length ?? 0, 0);
  console.log("[PASS] G2: Revoked user immediately lost RLS read access");

  // Append audit event & verify hash chain (G5)
  const { error: auditErr } = await admin.rpc("append_audit_log", {
    p_actor_id: ownerId,
    p_actor_email: ownerEmail,
    p_action: "test.live_verification",
    p_resource_type: "document",
    p_resource_id: docId,
    p_status: "success",
    p_metadata: { source: "live-supabase.mjs" },
  });
  assert.ifError(auditErr);

  // Direct mutation on audit_logs must be blocked even for service_role via trigger
  const { error: tamperErr } = await admin
    .from("audit_logs")
    .delete()
    .eq("resource_id", docId);
  assert.ok(tamperErr, "audit_logs DELETE must be blocked by append-only trigger");

  // Non-admin authenticated user must be blocked from verify_audit_log_chain()
  const { error: nonAdminVerifyErr } = await viewerClient.rpc(
    "verify_audit_log_chain"
  );
  assert.ok(
    nonAdminVerifyErr,
    "Non-admin must be blocked from verify_audit_log_chain()"
  );

  const { data: chainRes, error: verifyErr } = await admin.rpc(
    "verify_audit_log_chain"
  );
  assert.ifError(verifyErr);
  assert.equal(chainRes?.[0]?.is_valid, true);
  console.log("[PASS] G5: Append-only audit log trigger & hash chain verified");

  console.log("\nAll LIVE Supabase security integration checks passed!");
} finally {
  await cleanup();
}
