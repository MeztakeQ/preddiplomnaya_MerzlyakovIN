"""Django SQLite dialect backed by SQLCipher's DB-API driver."""
from collections.abc import Mapping
from itertools import chain
from sqlite3 import dbapi2 as sqlite

from django.db.backends.sqlite3.base import DatabaseWrapper as SQLiteBackend, SQLiteCursorWrapper
from django.db.backends.sqlite3._functions import register as register_functions
from django.utils.asyncio import async_unsafe
from django.core.exceptions import ImproperlyConfigured
try:
    from sqlcipher3 import dbapi2 as cipher
except ImportError as exc:
    # Обычный sqlite3 здесь недопустим: иначе каталог окажется незашифрованным.
    raise ImproperlyConfigured(
        "Не удалось загрузить SQLCipher. На Windows запустите start_windows.bat "
        "или установите requirements.txt в новом виртуальном окружении. "
        "Рекомендуется 64-битный Python 3.12. Подробности: WINDOWS_START.md."
    ) from exc
from registry.crypto import database_key


class CipherCursor(cipher.Cursor):
    convert_query = SQLiteCursorWrapper.convert_query

    def execute(self, query, params=None):
        if params is None:
            return super().execute(query)
        names = list(params) if isinstance(params, Mapping) else None
        return super().execute(self.convert_query(query, param_names=names), params)

    def executemany(self, query, params):
        rows = iter(params)
        first = next(rows, None)
        if first is None:
            return self
        names = list(first) if isinstance(first, Mapping) else None
        return super().executemany(self.convert_query(query, param_names=names), chain([first], rows))


class DatabaseWrapper(SQLiteBackend):
    Database = cipher

    @async_unsafe
    def get_new_connection(self, conn_params):
        for name, fn in sqlite.converters.items():
            cipher.register_converter(name, fn)
        for (kind, _), fn in sqlite.adapters.items():
            cipher.register_adapter(kind, fn)
        conn = cipher.connect(**conn_params)
        if not conn.execute("PRAGMA cipher_version").fetchone():
            conn.close()
            raise ImproperlyConfigured("Драйвер не поддерживает SQLCipher. Запуск без шифрования запрещён.")
        conn.execute(f"""PRAGMA key = "x'{database_key().hex()}'" """)
        conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
        register_functions(conn)
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA temp_store=MEMORY")
        for command in self.init_commands:
            if command.strip():
                conn.execute(command)
        return conn

    def create_cursor(self, name=None):
        return self.connection.cursor(factory=CipherCursor)
