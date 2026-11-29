"""Общая транзакция для переключения снимков, загрузки и выдачи документов."""
from contextlib import contextmanager
from functools import wraps
from django.db import transaction
from django.db.models import F
from .models import ArchiveState


@contextmanager
def archive_lock():
    with transaction.atomic():
        ArchiveState.objects.get_or_create(pk=1)
        # UPDATE блокирует строку в PostgreSQL и запись в SQLCipher/SQLite.
        # Блокировка берётся ДО чтения файлов: восстановление не смешается с выдачей.
        ArchiveState.objects.filter(pk=1).update(sequence=F("sequence"))
        yield ArchiveState.objects.get(pk=1)


def archive_transaction(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        with archive_lock():
            return view(*args, **kwargs)
    return wrapped


def mark_changed():
    """После изменения данных отметка «состояние из копии» перестаёт быть точной."""
    from django.utils import timezone
    ArchiveState.objects.filter(pk=1).update(sequence=F("sequence") + 1,
        restored_from=None, updated=timezone.now())
