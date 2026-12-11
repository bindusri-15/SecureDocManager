import fs from "node:fs";
import path from "node:path";
import dotenv from "dotenv";
import { createClient } from "@supabase/supabase-js";

const envPath = path.resolve(process.cwd(), ".env.local");
if (!fs.existsSync(envPath)) {
  console.error("MISSING: .env.local was not found at", envPath);
  console.error("Create .env.local from .env.example with your Supabase project credentials.");
  process.exit(1);
}

dotenv.config({ path: envPath });

const url = process.env.NEXT_PUBLIC_SUPABASE_URL?.trim();
const anonKey = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY?.trim();
const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY?.trim();

const checks = [];
function record(name, ok, detail) {
  checks.push({ name, ok, detail });
  const icon = ok ? "PASS" : "FAIL";
  console.log(`[${icon}] ${name}: ${detail}`);
}

const isPlaceholder = (v) =>
  !v ||
  v.includes("your-project-ref") ||
  v.includes("your-supabase") ||
  v.includes("<paste-");

record("NEXT_PUBLIC_SUPABASE_URL", !isPlaceholder(url) && url.startsWith("https://"), !isPlaceholder(url) ? "Configured" : "Missing or placeholder");
record("NEXT_PUBLIC_SUPABASE_ANON_KEY", !isPlaceholder(anonKey) && anonKey.length >= 20, !isPlaceholder(anonKey) ? "Configured" : "Missing or placeholder");
record("SUPABASE_SERVICE_ROLE_KEY", !isPlaceholder(serviceKey) && serviceKey.length >= 20, !isPlaceholder(serviceKey) ? "Configured" : "Missing or placeholder");

if (checks.some((c) => !c.ok)) {
  console.error("\nFix the missing environment variables in .env.local and re-run.");
  process.exit(1);
}

const admin = createClient(url, serviceKey, {
  auth: { autoRefreshToken: false, persistSession: false },
});

const anon = createClient(url, anonKey, {
  auth: { autoRefreshToken: false, persistSession: false },
});

// 1. Check required tables exist and are queryable by service_role
for (const table of ["profiles", "documents", "document_shares", "audit_logs"]) {
  const { error } = await admin.from(table).select("id").limit(1);
  record(
    `Table public.${table} (service_role)`,
    !error,
    error ? `${error.code ?? ""} ${error.message || "Permission or schema error"}`.trim() : "Exists and queryable"
  );
}

// 2. Check anonymous client cannot read protected tables (RLS / privilege check)
for (const table of ["profiles", "documents", "document_shares", "audit_logs"]) {
  const { data, error } = await anon.from(table).select("id").limit(1);
  const isNetworkErr = error?.message?.includes("fetch failed");
  const blocked = !isNetworkErr && (Boolean(error) || (Array.isArray(data) && data.length === 0));
  record(
    `Anon RLS check (${table})`,
    blocked,
    error ? (isNetworkErr ? `Network failure (${error.message})` : `Blocked (${error.message})`) : `Returned ${data?.length ?? 0} rows`
  );
}

// 3. Check audit_logs hash-chain verification RPC
const { data: chainData, error: chainError } = await admin.rpc("verify_audit_log_chain");
record(
  "RPC verify_audit_log_chain()",
  !chainError && Array.isArray(chainData) && chainData[0]?.is_valid === true,
  chainError ? chainError.message : JSON.stringify(chainData?.[0] ?? null)
);

// 4. Check private storage bucket 'documents'
const { data: bucket, error: bucketError } = await admin.storage.getBucket("documents");
record(
  "Private Storage bucket 'documents'",
  !bucketError && bucket?.public === false,
  bucketError
    ? bucketError.message
    : `Exists (public=${bucket.public}, file_size_limit=${bucket.file_size_limit})`
);

if (checks.some((c) => !c.ok)) {
  console.error("\nOne or more Stage 2 Supabase checks failed. Please run supabase/all_migrations.sql (or 005_table_grants.sql) in the Supabase SQL Editor.");
  process.exit(1);
}

console.log("\nAll Supabase connection and Stage 2 migration checks passed!");
