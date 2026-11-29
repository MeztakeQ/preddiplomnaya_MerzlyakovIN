"""Серверная регистрация входов, выходов и неудачных попыток аутентификации."""
from django.contrib.auth.signals import user_logged_in, user_logged_out, user_login_failed
from django.dispatch import receiver
from .models import Event, SecurityProfile


@receiver(user_logged_in)
def login_event(sender, user, request=None, **kwargs):
    if request is not None:
        profile, _ = SecurityProfile.objects.get_or_create(user=user)
        request.session["archive_session_epoch"] = str(profile.session_epoch)
        # Вход по паролю никогда не наследует подтверждение второго фактора.
        for key in ("verified_admin", "factor_user", "factor_generation", "factor_verified_at"):
            request.session.pop(key, None)
    Event.objects.create(actor=user, action="Вход в архив")


@receiver(user_logged_out)
def logout_event(sender, user, **kwargs):
    if user:
        Event.objects.create(actor=user, action="Выход из архива")


@receiver(user_login_failed)
def failed_login(sender, **kwargs):
    Event.objects.create(action="Неудачная попытка входа")
