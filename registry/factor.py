"""Настройка TOTP, одноразовое восстановление и проверка фактора на сервере."""
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone as dt_timezone
from hashlib import sha256
from hmac import compare_digest
from io import BytesIO

import pyotp
import qrcode
import qrcode.image.svg
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import HttpResponse
from django.shortcuts import redirect, render
from django.utils import timezone
from django.utils.crypto import salted_hmac
from django.views.decorators.http import require_POST

from .crypto import archive_key
from .locking import archive_transaction
from .middleware import over_limit
from .models import AdminFactor, AttemptBucket, Event, RecoveryCode, SecurityPolicy, SecurityProfile


def create_secret(user_id):
    nonce = os.urandom(12)
    aad = f"archive:admin-totp:{user_id}".encode()
    return nonce + AESGCM(archive_key()).encrypt(nonce, pyotp.random_base32().encode(), aad)


def secret_for(item):
    blob = bytes(item.secret)
    return AESGCM(archive_key()).decrypt(blob[:12], blob[12:],
        f"archive:admin-totp:{item.user_id}".encode()).decode()


def required_for(user):
    scope = SecurityPolicy.objects.filter(pk=1).values_list("mfa_scope", flat=True).first() or "optional"
    return scope == "all" or (user.is_superuser and (settings.REQUIRE_ADMIN_FACTOR or scope == "admins"))


def is_verified(request, item):
    return (item is not None and item.confirmed and request.session.get("factor_user") == request.user.pk
            and request.session.get("factor_generation") == str(item.generation))


def mark_verified(request, item):
    request.session.cycle_key()
    request.session["factor_user"] = request.user.pk
    request.session["factor_generation"] = str(item.generation)
    request.session["factor_verified_at"] = timezone.now().isoformat()
    request.session["verified_admin"] = request.user.pk  # совместимость с прежними сеансами; не проверяется как доказательство


def clear_limit(identity):
    AttemptBucket.objects.filter(token=salted_hmac("archive-throttle", identity).hexdigest()).delete()


def consume_code(item, value, allow_recovery=True):
    """Вызывать под archive_transaction: один TOTP/резервный код потребляется атомарно."""
    if over_limit(f"totp:{item.user_id}", 8):
        return False
    value = value.strip()
    if len(value) == 6 and value.isascii() and value.isdigit():
        token = pyotp.TOTP(secret_for(item))
        now = token.timecode(datetime.now(dt_timezone.utc))
        for step in (now, now - 1, now + 1):
            if step > item.last_step and compare_digest(value, token.generate_otp(step)):
                item.last_step = step
                item.save(update_fields=["last_step"])
                clear_limit(f"totp:{item.user_id}")
                return True
    elif allow_recovery and item.confirmed:
        normalized = value.replace("-", "").upper()
        if len(normalized) == 32 and all(c in "0123456789ABCDEF" for c in normalized):
            digest = sha256(normalized.encode("ascii")).hexdigest()
            code = RecoveryCode.objects.filter(factor=item, digest=digest, used_at=None).first()
            if code:
                code.used_at = timezone.now()
                code.save(update_fields=["used_at"])
                Event.objects.create(actor_id=item.user_id, action="Использован резервный код 2FA")
                clear_limit(f"totp:{item.user_id}")
                return True
    return False


def reauthenticate(request, require_factor=True):
    """Изменение защиты требует пароля и, если настроен, нового кода 2FA."""
    if over_limit(f"security-password:{request.user.pk}", 8):
        messages.error(request, "Слишком много попыток. Повторите через 15 минут.")
        return False
    if not request.user.check_password(request.POST.get("password", "")):
        Event.objects.create(actor=request.user, action="Отказ при подтверждении настройки защиты")
        messages.error(request, "Текущий пароль не подошёл.")
        return False
    item = AdminFactor.objects.filter(user=request.user, confirmed=True).first()
    if require_factor and item and not consume_code(item, request.POST.get("code", "")):
        Event.objects.create(actor=request.user, action="Отказ при проверке второго фактора")
        messages.error(request, "Введите новый код аутентификатора или неиспользованный резервный код.")
        return False
    clear_limit(f"security-password:{request.user.pk}")
    return True


def new_recovery_codes(item):
    """128 бит случайности на код. В БД сохраняется только SHA-256; выдача — один раз."""
    item.recovery_codes.all().delete()
    codes = [secrets.token_hex(16).upper() for _ in range(8)]
    RecoveryCode.objects.bulk_create([RecoveryCode(factor=item, digest=sha256(c.encode()).hexdigest()) for c in codes])
    return ["-".join(c[i:i+8] for i in range(0, 32, 8)) for c in codes]


def setup_allowed(request, item):
    grant = request.session.get("factor_setup", {})
    return (item is not None and not item.confirmed and grant.get("generation") == str(item.generation)
            and isinstance(grant.get("until"), (int, float)) and grant["until"] > timezone.now().timestamp()
            and item.started > timezone.now() - timedelta(minutes=10))


def render_account(request, item=None, recovery_codes=None):
    from .sessions import session_rows
    from .local_tls import loopback_request
    item = item or AdminFactor.objects.filter(user=request.user).first()
    pending = setup_allowed(request, item) and (request.is_secure() or loopback_request(request))
    return render(request, "account_security.html", {"factor": item, "required": required_for(request.user),
        "secret": secret_for(item) if pending else "", "pending": pending,
        "recovery_remaining": item.recovery_codes.filter(used_at=None).count() if item else 0,
        "recovery_codes": recovery_codes, "sessions": session_rows(request, own=True),
        "setup_open": not item or not item.confirmed})


@login_required
def account_security(request):
    return render_account(request)


@login_required
@require_POST
@archive_transaction
def begin_setup(request):
    from .local_tls import loopback_request
    if not request.is_secure() and not loopback_request(request):
        messages.error(request, "Подключайте 2FA по HTTPS или на локальном компьютере через localhost.")
        return redirect("account_security")
    item = AdminFactor.objects.filter(user=request.user).first()
    if item and item.confirmed:
        return redirect("account_security")
    if not reauthenticate(request, require_factor=False):
        return redirect("account_security")
    if item:
        item.delete()
    item = AdminFactor.objects.create(user=request.user, secret=create_secret(request.user.pk))
    request.session["factor_setup"] = {"generation": str(item.generation),
        "until": (timezone.now() + timedelta(minutes=10)).timestamp()}
    Event.objects.create(actor=request.user, action="Начата настройка 2FA")
    return redirect("account_security")


@login_required
def setup_qr(request):
    from .local_tls import loopback_request
    if not request.is_secure() and not loopback_request(request):
        return HttpResponse(status=403)
    item = AdminFactor.objects.filter(user=request.user).first()
    if not setup_allowed(request, item):
        return HttpResponse(status=404)
    uri = pyotp.TOTP(secret_for(item)).provisioning_uri(name=request.user.username, issuer_name="Электронный архив")
    stream = BytesIO()
    qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage, border=4).save(stream)
    # QR создаётся локально: секрет не отправляется стороннему генератору изображений.
    return HttpResponse(stream.getvalue(), content_type="image/svg+xml",
                        headers={"Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff"})


@login_required
@require_POST
@archive_transaction
def confirm_setup(request):
    from .local_tls import loopback_request
    if not request.is_secure() and not loopback_request(request):
        return HttpResponse("Подтверждение 2FA доступно по HTTPS или через localhost.", status=403)
    item = AdminFactor.objects.filter(user=request.user).first()
    if not setup_allowed(request, item):
        messages.error(request, "Настройка истекла. Начните подключение заново.")
        return redirect("account_security")
    if not consume_code(item, request.POST.get("code", ""), allow_recovery=False):
        Event.objects.create(actor=request.user, action="Отказ при проверке второго фактора")
        messages.error(request, "Код не подошёл или уже использован. Проверьте время на телефоне.")
        return redirect("account_security")
    item.confirmed = True
    item.generation = uuid.uuid4()
    item.save(update_fields=["confirmed", "generation"])
    codes = new_recovery_codes(item)
    from .sessions import revoke_others
    revoke_others(request)
    mark_verified(request, item)
    request.session.pop("factor_setup", None)
    Event.objects.create(actor=request.user, action="Включена двухфакторная аутентификация")
    messages.success(request, "2FA включена. Сохраните резервные коды — повторно они не показываются.")
    return render_account(request, item, recovery_codes=codes)


@login_required
@require_POST
@archive_transaction
def disable_factor(request):
    if required_for(request.user):
        messages.error(request, "Политика архива требует 2FA для вашей учётной записи.")
        return redirect("account_security")
    item = AdminFactor.objects.filter(user=request.user, confirmed=True).first()
    if item and reauthenticate(request):
        item.delete()
        from .sessions import revoke_others
        revoke_others(request)
        for key in ("factor_user", "factor_generation", "factor_verified_at", "verified_admin"):
            request.session.pop(key, None)
        Event.objects.create(actor=request.user, action="Отключена двухфакторная аутентификация")
        messages.success(request, "2FA отключена. Остальные сеансы завершены.")
    return redirect("account_security")


@login_required
@require_POST
@archive_transaction
def regenerate_codes(request):
    item = AdminFactor.objects.filter(user=request.user, confirmed=True).first()
    if not item or not reauthenticate(request):
        return redirect("account_security")
    codes = new_recovery_codes(item)
    item.generation = uuid.uuid4()
    item.save(update_fields=["generation"])
    from .sessions import revoke_others
    revoke_others(request)
    mark_verified(request, item)
    Event.objects.create(actor=request.user, action="Обновлены резервные коды 2FA")
    messages.success(request, "Старые резервные коды отозваны. Остальные сеансы завершены.")
    return render_account(request, item, recovery_codes=codes)


@login_required
@archive_transaction
def verify(request):
    item = AdminFactor.objects.filter(user=request.user).first()
    if not item or not item.confirmed:
        return redirect("account_security") if required_for(request.user) else redirect("catalog")
    if is_verified(request, item):
        return redirect("catalog")
    error = ""
    if request.method == "POST":
        if consume_code(item, request.POST.get("code", "")):
            mark_verified(request, item)
            Event.objects.create(actor=request.user, action="Подтверждён второй фактор")
            return redirect("catalog")
        Event.objects.create(actor=request.user, action="Отказ при проверке второго фактора")
        error = "Код не подошёл, уже использован или превышен лимит попыток. Введите следующий код; после серии ошибок подождите 15 минут."
    return render(request, "factor.html", {"error": error})


class RequireAdminFactor:
    """Название сохранено для настроек 0.4; включённый фактор обязателен для любой роли."""
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.user.is_authenticated:
            item = AdminFactor.objects.filter(user=request.user).first()
            enabled = item and item.confirmed
            # Новый аккаунт сначала меняет известный администратору начальный пароль.
            # Если фактор уже подключён, он по-прежнему проверяется до смены пароля.
            if not enabled and SecurityProfile.objects.filter(user=request.user, must_change_password=True).exists():
                if request.path not in ("/account/password/", "/logout/", "/admin/logout/"):
                    return redirect("change_password")
                return self.get_response(request)
            if (enabled or required_for(request.user)) and not is_verified(request, item):
                allowed = {"/verify/", "/logout/", "/admin/logout/"}
                if not enabled:
                    allowed |= {"/account/security/", "/account/security/begin/", "/account/security/confirm/", "/account/security/qr/"}
                if request.path not in allowed:
                    return redirect("verify_factor" if enabled else "account_security")
        return self.get_response(request)
