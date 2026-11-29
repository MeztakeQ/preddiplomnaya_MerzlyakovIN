"""Шифрование PDF с проверкой подлинности и привязкой к документу и редакции."""
import base64
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured


def archive_key():
    """Берёт постоянный ключ из среды; локальный учебный режим создаёт закрытый файл ключа."""
    value = os.environ.get("ARCHIVE_DATA_KEY")
    if not value:
        if os.environ.get("POSTGRES_DB") or (settings.HTTPS_MODE and not settings.LOCAL_TLS):
            raise ImproperlyConfigured("Задайте постоянный ARCHIVE_DATA_KEY до запуска.")
        path = settings.BASE_DIR / ".archive-key"
        try:
            with open(path, "xb", opener=lambda name, flags: os.open(name, flags, 0o600)) as stream:
                stream.write(base64.urlsafe_b64encode(os.urandom(32)))
        except FileExistsError:
            pass
        value = path.read_bytes()
    key = base64.b64decode(value, altchars=b"-_", validate=True)
    if len(key) != 32:
        raise ImproperlyConfigured("ARCHIVE_DATA_KEY должен содержать 32 байта в Base64.")
    return key


def protect(data, document_id, revision):
    # Новый nonce для каждого шифрования. AAD не даёт переставить шифротекст к другой редакции.
    nonce = os.urandom(12)
    aad = f"archive:pdf:v1:{document_id}:{revision}".encode()
    return nonce + AESGCM(archive_key()).encrypt(nonce, bytes(data), aad)


def reveal(blob, document_id, revision):
    # При изменении файла или идентификатора AES-GCM выдаст InvalidTag, а файл не будет выдан.
    data = bytes(blob)
    if len(data) < 28:
        raise ValueError("Недостаточная длина шифротекста")
    aad = f"archive:pdf:v1:{document_id}:{revision}".encode()
    return AESGCM(archive_key()).decrypt(data[:12], data[12:], aad)


def database_key():
    """Отдельный ключ SQLCipher получаем через контекст HKDF, а не переиспользуем ключ PDF."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"archive:database:sqlcipher:v1").derive(archive_key())
