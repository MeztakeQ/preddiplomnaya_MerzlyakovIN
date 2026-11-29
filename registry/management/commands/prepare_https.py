"""Обновление локального сертификата, в том числе после истечения срока действия."""
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from registry.local_tls import prepare_local_https
from registry.locking import archive_lock
from registry.models import Event


class Command(BaseCommand):
    help = "Подготовить/продлить сертификат localhost. Не устанавливает доверие в ОС."

    def add_arguments(self, parser):
        parser.add_argument('--port', type=int, default=8443)
        parser.add_argument('--renew', action='store_true')

    def handle(self, port, renew, **options):
        if not settings.ALLOW_LOCAL_TLS_SETUP:
            raise CommandError("Это серверный профиль; используйте его способ управления TLS.")
        try:
            with archive_lock():
                info = prepare_local_https(port, renew=renew)
                Event.objects.create(action="Подготовлен локальный HTTPS через сервер")
        except (ValueError, OSError) as exc:
            raise CommandError(str(exc)) from exc
        self.stdout.write(f"Сертификат готов. SHA-256: {info['fingerprint']}")
        self.stdout.write("Подтвердите доверие к открытому сертификату и перезапустите start_windows.bat.")
