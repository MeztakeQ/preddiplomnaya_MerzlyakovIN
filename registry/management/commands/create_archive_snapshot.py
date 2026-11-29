"""Команда для планировщика: python manage.py create_archive_snapshot --label 'Ежедневная'."""
from django.core.management.base import BaseCommand, CommandError
from registry.backups import BackupError, create_backup, log_backup


class Command(BaseCommand):
    help = "Создать проверенный снимок архива; запись появится в веб-журнале копий."

    def add_arguments(self, parser):
        parser.add_argument("--label", default="Автоматическая копия")

    def handle(self, label, **options):
        try:
            item = create_backup(None, label, "automatic")
        except BackupError as exc:
            log_backup(None, "Ошибка автоматического копирования", detail=str(exc), success=False)
            raise CommandError(str(exc)) from exc
        self.stdout.write(f"Создана копия {item.pk}: {item.documents} документов, {item.versions} версий.")
