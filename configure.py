"""Create local Docker credentials, retaining secrets from earlier releases."""
import base64
import os
import secrets
from pathlib import Path

if __name__ == "__main__":
    path = Path(".env")
    current = path.read_text() if path.exists() else ""
    names = {line.split("=", 1)[0] for line in current.splitlines()}
    settings = {"POSTGRES_DB": "archive", "POSTGRES_USER": "archive",
                "POSTGRES_PASSWORD": secrets.token_urlsafe(48), "DJANGO_SECRET_KEY": secrets.token_urlsafe(48),
                "ARCHIVE_DATA_KEY": base64.urlsafe_b64encode(os.urandom(32)).decode()}
    with open(path, "a", opener=lambda name, flags: os.open(name, flags, 0o600)) as target:
        if current and not current.endswith("\n"):
            target.write("\n")
        for name, value in settings.items():
            if name not in names:
                target.write(f"{name}={value}\n")
    print("Настройки готовы. Сохраните защищённую копию ключей отдельно от базы.")
