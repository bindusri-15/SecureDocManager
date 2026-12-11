-- ============================================================================
-- Migration 004: Supabase Private Storage Bucket & Storage RLS Policies
-- SecureDocManager
-- ============================================================================

INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES (
  'documents',
  'documents',
  false, -- Strictly PRIVATE bucket: no public URLs
  26214400, -- 25 MB max file size
  ARRAY[
    'application/pdf',
    'text/plain',
    'text/csv',
    'text/markdown',
    'application/json',
    'image/png',
    'image/jpeg',
    'image/webp',
    'application/msword',
    'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    'application/vnd.openxmlformats-officedocument.presentationml.presentation'
  ]
)
ON CONFLICT (id) DO UPDATE
SET
  public = false,
  file_size_limit = EXCLUDED.file_size_limit,
  allowed_mime_types = EXCLUDED.allowed_mime_types;

-- Storage RLS on storage.objects
DROP POLICY IF EXISTS "storage_documents_select_authorized" ON storage.objects;
CREATE POLICY "storage_documents_select_authorized"
  ON storage.objects
  FOR SELECT
  TO authenticated
  USING (
    bucket_id = 'documents'
    AND public.is_active_user(auth.uid())
    AND EXISTS (
      SELECT 1
      FROM public.documents d
      WHERE d.storage_path = storage.objects.name
        AND (
          d.owner_id = auth.uid()
          OR public.has_document_share(d.id, auth.uid())
          OR public.is_active_admin(auth.uid())
        )
    )
  );

DROP POLICY IF EXISTS "storage_documents_insert_owner_folder" ON storage.objects;
CREATE POLICY "storage_documents_insert_owner_folder"
  ON storage.objects
  FOR INSERT
  TO authenticated
  WITH CHECK (
    bucket_id = 'documents'
    AND public.can_upload_documents(auth.uid())
    AND (storage.foldername(name))[1] = auth.uid()::text
  );

DROP POLICY IF EXISTS "storage_documents_delete_owner_or_admin" ON storage.objects;
CREATE POLICY "storage_documents_delete_owner_or_admin"
  ON storage.objects
  FOR DELETE
  TO authenticated
  USING (
    bucket_id = 'documents'
    AND public.is_active_user(auth.uid())
    AND (
      (storage.foldername(name))[1] = auth.uid()::text
      OR public.is_active_admin(auth.uid())
    )
  );
