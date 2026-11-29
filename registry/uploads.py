from django.core.files.uploadhandler import FileUploadHandler, StopUpload


class PdfSizeLimit(FileUploadHandler):
    """Stop oversized uploads before temporary-file storage receives their contents."""
    def receive_data_chunk(self, raw_data, start):
        from django.conf import settings
        # Более крупный лимит предусмотрен только для импорта зашифрованной копии администратором.
        backup = (self.request.path == "/backups/import/" and
                  getattr(getattr(self.request, "user", None), "is_superuser", False))
        limit = settings.ARCHIVE_BACKUP_MAX_BYTES if backup else 5 * 1024 * 1024
        if start + len(raw_data) > limit:
            raise StopUpload(connection_reset=False)
        return raw_data

    def file_complete(self, file_size):
        return None
