import os
import tempfile
from pathlib import Path
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import connection
from registry.crypto import database_key


class Command(BaseCommand):
    help = "Создать согласованную шифрованную копию локальной базы SQLCipher."

    def add_arguments(self, parser):
        parser.add_argument("destination", type=Path)

    def handle(self, destination, **options):
        if settings.DATABASES["default"]["ENGINE"] != "config.cipherdb":
            raise CommandError("Для PostgreSQL используйте штатное резервное копирование на шифрованный носитель.")
        from sqlcipher3 import dbapi2 as cipher
        if destination.exists():
            raise CommandError("Укажите новое имя файла копии.")
        fd, name = tempfile.mkstemp(dir=destination.parent)
        os.close(fd)
        target = cipher.connect(name)
        try:
            target.execute(f"""PRAGMA key="x'{database_key().hex()}'" """)
            connection.ensure_connection()
            connection.connection.backup(target, pages=256)
            if target.execute("PRAGMA integrity_check").fetchone() != ("ok",):
                raise CommandError("Проверка резервной копии завершилась ошибкой.")
            target.close()
            os.link(name, destination)
        finally:
            target.close()
            Path(name).unlink(missing_ok=True)
        self.stdout.write("Шифрованная копия создана и проверена.")
