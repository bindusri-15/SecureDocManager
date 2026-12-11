import crypto from "node:crypto";
import type {
  AuditChainVerification,
  AuditLogRecord,
  AuditStatus,
} from "@/lib/types";

export interface AuditEventInput {
  actorId: string | null;
  actorEmail: string | null;
  action: string;
  resourceType: string;
  resourceId?: string | null;
  status: AuditStatus;
  ipAddress?: string | null;
  userAgent?: string | null;
  metadata?: Record<string, unknown>;
}

export interface RequestAuditContext {
  ipAddress: string | null;
  userAgent: string | null;
}

export function extractRequestAuditContext(
  request: Request
): RequestAuditContext {
  const forwardedFor = request.headers.get("x-forwarded-for");
  const realIp = request.headers.get("x-real-ip");
  const ipAddress =
    (forwardedFor ? forwardedFor.split(",")[0]?.trim() : null) ||
    realIp?.trim() ||
    null;
  const rawUa = request.headers.get("user-agent");
  const userAgent = rawUa ? rawUa.slice(0, 300) : null;
  return { ipAddress, userAgent };
}

/**
 * Canonical SHA-256 hash calculation matching PostgreSQL `compute_audit_row_hash`.
 */
export function computeCanonicalAuditHash(params: {
  created_at: string;
  actor_id: string | null;
  actor_email: string | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  status: AuditStatus;
  ip_address: string | null;
  user_agent: string | null;
  metadata: Record<string, unknown>;
  prev_hash: string;
}): string {
  const isoMillis = new Date(params.created_at).toISOString();
  const payload = [
    isoMillis,
    params.actor_id ?? "",
    params.actor_email ?? "",
    params.action,
    params.resource_type,
    params.resource_id ?? "",
    params.status,
    params.ip_address ?? "",
    params.user_agent ?? "",
    JSON.stringify(params.metadata ?? {}),
    params.prev_hash,
  ].join("|");

  return crypto.createHash("sha256").update(payload, "utf8").digest("hex");
}

/**
 * Verifies a sequence of audit log records for gaps, broken prev_hash links,
 * or payload tampering (G5).
 */
export function verifyAuditChainRows(
  rows: AuditLogRecord[],
  hashFn: typeof computeCanonicalAuditHash = computeCanonicalAuditHash
): AuditChainVerification {
  const sorted = [...rows].sort((a, b) => a.seq_num - b.seq_num);
  let expectedSeq = 1;
  let expectedPrev = "GENESIS";
  let checked = 0;

  for (const row of sorted) {
    checked += 1;
    if (row.seq_num !== expectedSeq) {
      return {
        is_valid: false,
        total_rows: sorted.length,
        checked_rows: checked,
        first_broken_seq: row.seq_num,
        failure_reason: `Sequence gap detected: expected seq_num ${expectedSeq}, found ${row.seq_num}`,
      };
    }

    if (row.prev_hash !== expectedPrev) {
      return {
        is_valid: false,
        total_rows: sorted.length,
        checked_rows: checked,
        first_broken_seq: row.seq_num,
        failure_reason: `Broken prev_hash link at seq_num ${row.seq_num}`,
      };
    }

    const recomputed = hashFn({
      created_at: row.created_at,
      actor_id: row.actor_id,
      actor_email: row.actor_email,
      action: row.action,
      resource_type: row.resource_type,
      resource_id: row.resource_id,
      status: row.status,
      ip_address: row.ip_address,
      user_agent: row.user_agent,
      metadata: row.metadata,
      prev_hash: row.prev_hash,
    });

    if (recomputed !== row.row_hash) {
      return {
        is_valid: false,
        total_rows: sorted.length,
        checked_rows: checked,
        first_broken_seq: row.seq_num,
        failure_reason: `Hash mismatch (tampered payload) at seq_num ${row.seq_num}`,
      };
    }

    expectedPrev = row.row_hash;
    expectedSeq += 1;
  }

  return {
    is_valid: true,
    total_rows: sorted.length,
    checked_rows: checked,
    first_broken_seq: null,
    failure_reason: null,
  };
}
