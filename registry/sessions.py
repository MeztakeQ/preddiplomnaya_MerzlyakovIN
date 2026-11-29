"""Учёт сеансов и отзыв доступа без раскрытия ключа cookie в интерфейсе."""
import ipaddress
import uuid
from datetime import timedelta
from django.contrib import messages
from django.contrib.auth import logout
from django.contrib.auth.decorators import login_required
from django.contrib.sessions.models import Session
from django.db import IntegrityError, transaction
from django.http import HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect
from django.utils import timezone
from django.views.decorators.http import require_POST
from .locking import archive_transaction
from .models import Event, SecurityProfile, UserSession


def revoke_others(request):
    profile, _ = SecurityProfile.objects.get_or_create(user=request.user)
    profile.session_epoch = uuid.uuid4()
    profile.save(update_fields=["session_epoch"])
    request.session["archive_session_epoch"] = str(profile.session_epoch)
    keys = list(UserSession.objects.filter(user=request.user).exclude(session_id=request.session.session_key)
                .values_list("session_id", flat=True))
    Session.objects.filter(session_key__in=keys).delete()
    # Смена эпохи также отзывает старые сеансы, ещё не попавшие в список устройств.
    return len(keys)


def session_rows(request, own=False):
    query = UserSession.objects.select_related("user", "session").filter(session__expire_date__gt=timezone.now())
    if own or not request.user.is_superuser:
        query = query.filter(user=request.user)
    rows = []
    for item in query.order_by("-last_seen")[:100]:
        rows.append({"id": item.pk, "user": item.user, "address": item.address,
                     "agent": item.agent, "created": item.created, "last_seen": item.last_seen,
                     "current": item.session_id == request.session.session_key})
    return rows


@login_required
@require_POST
@archive_transaction
def close_session(request, pk):
    from .factor import reauthenticate
    query = UserSession.objects.all()
    if not request.user.is_superuser:
        query = query.filter(user=request.user)
    item = get_object_or_404(query, pk=pk)
    if item.session_id == request.session.session_key:
        return HttpResponseForbidden("Для текущего сеанса используйте кнопку выхода.")
    if reauthenticate(request):
        Session.objects.filter(session_key=item.session_id).delete()
        Event.objects.create(actor=request.user, action=f"Завершён сеанс пользователя #{item.user_id}")
        messages.success(request, "Сеанс завершён. Следующий запрос потребует входа.")
    return redirect("account_security")


@login_required
@require_POST
@archive_transaction
def close_others(request):
    from .factor import reauthenticate
    if reauthenticate(request):
        revoke_others(request)
        Event.objects.create(actor=request.user, action="Завершены остальные сеансы пользователя")
        messages.success(request, "Остальные сеансы завершены.")
    return redirect("account_security")


class AccountSessions:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.user.is_authenticated:
            profile, _ = SecurityProfile.objects.get_or_create(user=request.user)
            if request.session.get("archive_session_epoch") != str(profile.session_epoch):
                logout(request)
                messages.info(request, "Сеанс завершён. Войдите заново.")
                return redirect("login")
        response = self.get_response(request)
        if request.user.is_authenticated and request.session.session_key:
            key = request.session.session_key
            # SessionMiddleware сохранит изменённый сеанс позже; сам ключ уже создан при login/cycle_key.
            if Session.objects.filter(session_key=key).exists():
                try:
                    address = str(ipaddress.ip_address(request.META.get("REMOTE_ADDR", "")))
                except ValueError:
                    address = None
                try:
                    with transaction.atomic():
                        item, created = UserSession.objects.get_or_create(session_id=key, defaults={"user": request.user,
                            "address": address, "agent": request.META.get("HTTP_USER_AGENT", "")[:240]})
                except IntegrityError:
                    # Параллельный выход мог удалить Session после проверки exists().
                    return response
                if not created and item.last_seen < timezone.now() - timedelta(minutes=1):
                    UserSession.objects.filter(pk=item.pk).update(last_seen=timezone.now())
        return response


class RequirePasswordChange:
    """Начальный пароль открывает только смену пароля и проверку уже подключённой 2FA."""
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if (request.user.is_authenticated
                and SecurityProfile.objects.filter(user=request.user, must_change_password=True).exists()
                and request.path not in ('/account/password/', '/verify/', '/logout/', '/admin/logout/')):
            return redirect('change_password')
        return self.get_response(request)
