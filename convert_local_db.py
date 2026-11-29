"""Run offline before starting v3 with a database from a previous release."""
import os
import tempfile
from pathlib import Path

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
from registry.crypto import database_key
from sqlcipher3 import dbapi2 as cipher


def convert(source, destination):
    if destination.exists():
        raise FileExistsError("Целевая база уже существует. Повторная конвертация остановлена.")
    if not source.is_file():
        raise FileNotFoundError("db.sqlite3 отсутствует. Для новой установки достаточно migrate.")
    fd, temporary = tempfile.mkstemp(dir=destination.parent, suffix=".converting")
    os.close(fd)
    connection = cipher.connect(source.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        key = database_key().hex()
        connection.execute(f"""ATTACH DATABASE ? AS protected KEY "x'{key}'" """, (temporary,))
        connection.execute("SELECT sqlcipher_export('protected')").fetchone()
        if connection.execute("PRAGMA protected.integrity_check").fetchone() != ("ok",):
            raise ValueError("Не пройдена проверка целостности.")
        connection.execute("DETACH DATABASE protected")
        os.link(temporary, destination)
    finally:
        connection.close()
        Path(temporary).unlink(missing_ok=True)


if __name__ == "__main__":
    root = Path(__file__).resolve().parent
    convert(root / "db.sqlite3", root / "archive.cipherdb")
    print("Создана шифрованная копия. Выполните migrate и проверьте выдачу PDF. Исходная база сохранена.")
