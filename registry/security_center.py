"""Проверки состояния защиты: конкретные наблюдения, действия и история результатов."""
import json
from datetime import timedelta
from django.conf import settings
from django.contrib import messages
from django.contrib.auth import get_user_model
from django.contrib.auth.decorators import login_required
from django.db.models import Q, Sum
from django.http import HttpResponse, HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect
from django.utils import timezone
from django.views.decorators.http import require_POST
from .factor import reauthenticate, required_for
from .locking import archive_transaction
from .models import (AdminFactor, Backup, Enrollment, Event, IntegrityRun, SecurityPolicy, SecurityScan, UserSession, Version)
from .sessions import session_rows
from . import local_tls
from .views import page


def check_rows(request):
    now = timezone.now()
    admins = get_user_model().objects.filter(is_active=True, is_superuser=True)
    covered = admins.filter(adminfactor__confirmed=True).count()
    backup = Backup.objects.filter(status="verified").only("created", "verified_at").first()
    integrity = IntegrityRun.objects.first()
    versions = Version.objects.filter(is_active=True, document__is_active=True).count()
    recent_changes = Event.objects.filter(created__gt=integrity.created if integrity else now, action__icontains="восстанов").exists()
    failures = Event.objects.filter(created__gte=now-timedelta(hours=24)).filter(
        Q(action="Неудачная попытка входа") | Q(action="Отказ при проверке второго фактора")).count()
    info = local_tls.certificate_info() if settings.ALLOW_LOCAL_TLS_SETUP else {}
    checks = []
    def add(key, title, status, detail, action):
        checks.append({"key": key, "title": title, "status": status, "detail": detail, "action": action})
    add("transport", "Защищённое соединение", "ok" if request.is_secure() else "attention",
        "Текущий запрос получен по HTTPS." if request.is_secure() else "Текущий запрос получен по HTTP.", "tls")
    cookies = settings.SESSION_COOKIE_SECURE and settings.CSRF_COOKIE_SECURE
    add("cookies", "Защита сеанса", "ok" if cookies else "attention",
        "Cookies передаются только по HTTPS." if cookies else "Secure-флаг cookies отключён в локальном HTTP-профиле.", "tls")
    add("mfa", "2FA администраторов", "ok" if admins.exists() and covered == admins.count() else "attention",
        f"Подключено у {covered} из {admins.count()} активных администраторов.", "account_security")
    add("policy", "Политика второго фактора", "ok" if required_for(request.user) else "attention",
        "Для администратора 2FA обязательна." if required_for(request.user) else "Обязательная 2FA администратора не включена.", "policy")
    backup_fresh = backup and backup.created >= now-timedelta(days=7)
    add("backup", "Актуальная резервная копия", "ok" if backup_fresh else "attention",
        "Проверенная копия создана за последние 7 дней." if backup_fresh else "Нет проверенной копии за последние 7 дней.", "backups")
    quota = settings.ARCHIVE_BACKUP_QUOTA_BYTES
    used = Backup.objects.aggregate(total=Sum("size"))["total"] or 0
    add("quota", "Место для копий", "ok" if used < quota*0.8 else "attention",
        f"Использовано {used // 1024 // 1024} из {quota // 1024 // 1024} МиБ.", "backups")
    if versions == 0:
        add("integrity", "Целостность файлов", "info", "В текущем архиве пока нет файлов для проверки.", "integrity")
    else:
        fresh = integrity and integrity.created >= now-timedelta(days=7) and integrity.checked == versions and not recent_changes
        add("integrity", "Целостность файлов", "danger" if integrity and integrity.failures else "ok" if fresh else "attention",
            f"Последняя проверка: ошибок {len(integrity.failures)}." if integrity else "Проверка ещё не запускалась.", "integrity")
    add("failures", "Неуспешные входы за 24 часа", "attention" if failures >= 10 else "ok",
        f"Неуспешных проверок пароля и второго фактора: {failures}. Порог внимания: 10.", "journal")
    if settings.LOCAL_TLS and info.get("exists"):
        add("certificate", "Локальный сертификат", "ok" if info.get("valid") and info.get("days", 0) > 14 else "attention",
            f"До окончания: {info.get('days', 0)} дней." if info.get("valid") else info.get("error", "Требуется проверка."), "tls")
    add("database", "Шифрование каталога", "ok" if settings.DATABASES["default"]["ENGINE"] == "config.cipherdb" else "info",
        "Используется SQLCipher." if settings.DATABASES["default"]["ENGINE"] == "config.cipherdb" else
        "PostgreSQL: PDF зашифрованы приложением; шифрование диска проверяется отдельно.", "")
    return checks


@login_required
def center(request):
    if not request.user.is_superuser:
        return HttpResponseForbidden("Доступно администратору.")
    now = timezone.now()
    checks = check_rows(request)
    counts = {status: sum(c["status"] == status for c in checks) for status in ("ok", "attention", "danger", "info")}
    trend = []
    for days in reversed(range(7)):
        date = (now-timedelta(days=days)).date()
        events = Event.objects.filter(created__date=date)
        trend.append({"date": date, "total": events.count(), "failed": events.filter(
            Q(action="Неудачная попытка входа") | Q(action="Отказ при проверке второго фактора")).count()})
    return page(request, "security.html", checks=checks, counts=counts,
        factor=AdminFactor.objects.filter(user=request.user, confirmed=True).first(),
        policy=SecurityPolicy.objects.filter(pk=1).first(), environment_mfa=settings.REQUIRE_ADMIN_FACTOR,
        tls=local_tls.certificate_info() if settings.ALLOW_LOCAL_TLS_SETUP else {},
        can_setup_tls=local_tls.can_manage(request), transport_secure=request.is_secure(),
        latest=IntegrityRun.objects.select_related("actor").first(), runs=IntegrityRun.objects.select_related("actor")[:8],
        scans=SecurityScan.objects.select_related("actor")[:8], trend=trend,
        sessions=session_rows(request), session_count=UserSession.objects.filter(session__expire_date__gt=now).count(),
        active_users=get_user_model().objects.filter(is_active=True).count(),
        protected_users=AdminFactor.objects.filter(confirmed=True, user__is_active=True).count(),
        pending=Enrollment.objects.filter(state="pending").count(),
        security_events=Event.objects.filter(Q(action__icontains="фактор") | Q(action__icontains="2FA") |
            Q(action__icontains="сеанс") | Q(action__icontains="HTTPS") | Q(action="Неудачная попытка входа"))
            .select_related("actor")[:12])


@login_required
@require_POST
@archive_transaction
def run_scan(request):
    if not request.user.is_superuser:
        return HttpResponseForbidden()
    SecurityScan.objects.create(actor=request.user, checks=check_rows(request))
    Event.objects.create(actor=request.user, action="Выполнена проверка настроек защиты")
    messages.success(request, "Результат проверки сохранён. Отчёт доступен в истории.")
    return redirect("security_center")


@login_required
def scan_report(request, pk):
    if not request.user.is_superuser:
        return HttpResponseForbidden()
    scan = get_object_or_404(SecurityScan, pk=pk)
    response = HttpResponse(json.dumps({"archive_release": "0.5", "created": scan.created.isoformat(),
        "scope": "Проверка настроек приложения; не аудит соответствия", "checks": scan.checks},
        ensure_ascii=False, indent=2), content_type="application/json; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="archive-security-{scan.pk}.json"'
    return response


@login_required
@require_POST
@archive_transaction
def set_policy(request):
    if not request.user.is_superuser:
        return HttpResponseForbidden()
    scope = request.POST.get("scope")
    if scope not in ("optional", "admins", "all"):
        return HttpResponse(status=400)
    if settings.REQUIRE_ADMIN_FACTOR and scope == "optional":
        messages.error(request, "Среда запуска требует 2FA администратора. Эта настройка не может её отключить.")
    elif not AdminFactor.objects.filter(user=request.user, confirmed=True).exists():
        messages.error(request, "Сначала подключите 2FA своей учётной записи и сохраните резервные коды.")
    elif reauthenticate(request):
        SecurityPolicy.objects.update_or_create(pk=1, defaults={"mfa_scope": scope, "updated_by": request.user})
        Event.objects.create(actor=request.user, action=f"Изменена политика 2FA: {scope}")
        messages.success(request, "Политика обновлена. Требование применяется при следующем обращении пользователя.")
    return redirect("security_center")


@login_required
@require_POST
@archive_transaction
def prepare_https(request):
    if not request.user.is_superuser or not local_tls.can_manage(request):
        return HttpResponseForbidden("Локальная настройка доступна только администратору на этом компьютере.")
    if reauthenticate(request):
        try:
            port = int(request.POST.get("port", "8443"))
            local_tls.prepare_local_https(port, renew=request.POST.get("renew") == "yes")
        except (ValueError, OSError, TypeError):
            messages.error(request, "Не удалось подготовить TLS. Проверьте порт, права на каталог tls и существующую пару сертификата и ключа. Если сертификат истёк, выберите обновление.")
        else:
            Event.objects.create(actor=request.user, action="Подготовлен локальный HTTPS")
            messages.success(request, "HTTPS подготовлен. Установите доверие к открытому сертификату, затем перезапустите start_windows.bat. Следующий запуск выберет HTTPS.")
    return redirect("security_center")


@login_required
def public_certificate(request):
    if not request.user.is_superuser or not local_tls.can_manage(request):
        return HttpResponseForbidden()
    cert_path, _ = local_tls.paths()
    if not cert_path.exists():
        return HttpResponse(status=404)
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    public = x509.load_pem_x509_certificate(cert_path.read_bytes()).public_bytes(serialization.Encoding.DER)
    return HttpResponse(public, content_type="application/pkix-cert",
        headers={"Content-Disposition": 'attachment; filename="archive-localhost.cer"'})
