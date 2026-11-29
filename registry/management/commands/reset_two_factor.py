"""Аварийный сброс только через доверенный доступ к серверу; действие остаётся в журнале."""
import uuid
from django.contrib.auth import get_user_model
from django.contrib.sessions.models import Session
from django.core.management.base import BaseCommand, CommandError
from registry.factor import clear_limit
from registry.locking import archive_lock
from registry.models import AdminFactor, Event, SecurityProfile, UserSession


class Command(BaseCommand):
    help = "Сбросить потерянный второй фактор после проверки личности владельца; завершить его сеансы."

    def add_arguments(self, parser):
        parser.add_argument('username')
        parser.add_argument('--confirm-user', required=True)

    def handle(self, username, confirm_user, **options):
        if username != confirm_user:
            raise CommandError("Повторно укажите то же имя пользователя в --confirm-user.")
        try:
            user = get_user_model().objects.get(username=username)
        except get_user_model().DoesNotExist as exc:
            raise CommandError("Пользователь не найден.") from exc
        with archive_lock():
            AdminFactor.objects.filter(user=user).delete()
            SecurityProfile.objects.update_or_create(user=user, defaults={"session_epoch": uuid.uuid4()})
            Session.objects.filter(session_key__in=UserSession.objects.filter(user=user).values('session_id')).delete()
            clear_limit(f"totp:{user.pk}")
            Event.objects.create(action=f"Аварийный сброс 2FA через сервер: пользователь #{user.pk}")
        self.stdout.write("Фактор сброшен, сеансы отозваны. Пароль сохранён; при обязательной политике потребуется подключить 2FA заново.")
