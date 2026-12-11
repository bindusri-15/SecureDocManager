export type UserRole = "admin" | "owner" | "viewer";

export type SharePermission = "viewer";

export type AuditStatus = "success" | "denied" | "error";

export interface UserProfile {
  id: string;
  email: string;
  full_name: string;
  role: UserRole;
  is_active: boolean;
  created_at: string;
  updated_at: string;
}

export interface DocumentRecord {
  id: string;
  owner_id: string;
  title: string;
  description: string;
  file_name: string;
  file_size: number;
  mime_type: string;
  storage_path: string;
  sha256_checksum: string;
  tags: string[];
  created_at: string;
  updated_at: string;
}

export interface DocumentWithAccess extends DocumentRecord {
  owner_name: string | null;
  owner_email: string | null;
  access_level: "owner" | "admin" | "viewer";
  can_view: boolean;
  can_download: boolean;
  share_count?: number;
}

export interface DocumentShareRecord {
  id: string;
  document_id: string;
  shared_with_user_id: string;
  shared_by_user_id: string;
  permission: SharePermission;
  can_view: boolean;
  can_download: boolean;
  created_at: string;
  recipient?: {
    id: string;
    email: string;
    full_name: string;
    role: UserRole;
    is_active: boolean;
  } | null;
}

export interface AuditLogRecord {
  seq_num: number;
  id: string;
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
  row_hash: string;
}

export interface AuditChainVerification {
  is_valid: boolean;
  total_rows: number;
  checked_rows: number;
  first_broken_seq: number | null;
  failure_reason: string | null;
}
