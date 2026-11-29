"""Аварийное восстановление переносимой копии только в предварительно мигрированную пустую базу."""
import json
from pathlib import Path
from django.contrib.auth.models import User
from django.core import serializers
from django.core.management.base import BaseCommand, CommandError
from django.core.management.color import no_style
from django.db import connection, transaction
from registry.backups import BackupError, DATA_MODELS, decode_payload, validate_contents
from registry.models import ArchiveState, Document, Event


class Command(BaseCommand):
    help = "Полностью восстановить данные .earc в НОВУЮ базу с тем же ключом ARCHIVE_DATA_KEY."

    def add_arguments(self, parser):
        parser.add_argument("source", type=Path)

    def handle(self, source, **options):
        from django.conf import settings
        if source.stat().st_size > settings.ARCHIVE_BACKUP_MAX_BYTES:
            raise CommandError("Файл превышает допустимый размер.")
        try:
            data = decode_payload(source.read_bytes())
            validate_contents(data)
        except BackupError as exc:
            raise CommandError(str(exc)) from exc
        with transaction.atomic():
            if any(model.objects.exists() for model in DATA_MODELS):
                raise CommandError("База содержит данные. Команда разрешена только для новой базы после migrate.")
            # Нет исполнения SQL или кода из копии; используется штатный JSON-десериализатор Django.
            for item in serializers.deserialize("json", json.dumps(data["fixture"])):
                item.save()
            ArchiveState.objects.update_or_create(pk=1, defaults={"database_id": data["database_id"],
                "sequence": 0, "restored_from": None})
            # В PostgreSQL после вставки с явными ID нужно переставить последовательности.
            with connection.cursor() as cursor:
                for statement in connection.ops.sequence_reset_sql(no_style(), DATA_MODELS):
                    cursor.execute(statement)
            Event.objects.create(action="Аварийное восстановление в новую базу завершено")
        self.stdout.write("Данные восстановлены. Сеансы не переносились; войдите заново и проверьте настройки среды.")
