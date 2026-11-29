"""Общие ограничения запросов, заголовки защиты и согласованность операций."""
from datetime import timedelta
from django.db import transaction
from django.http import HttpResponse
from django.utils import timezone
from django.utils.crypto import salted_hmac
from .models import AttemptBucket


def over_limit(identity, limit):
    now = timezone.now()
    token = salted_hmac("archive-throttle", identity).hexdigest()
    with transaction.atomic():
        row, _ = AttemptBucket.objects.select_for_update().get_or_create(token=token, defaults={"starts": now})
        if row.starts <= now - timedelta(minutes=15):
            row.starts, row.attempts = now, 0
        if row.attempts >= limit:
            return True
        row.attempts += 1
        row.save()
    return False


class ArchiveSecurity:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        path = request.path.rstrip("/")
        if request.method == "POST" and path in ("/login", "/admin/login", "/register"):
            address = request.META.get("REMOTE_ADDR", "")
            operation = "register" if path == "/register" else "login"
            if over_limit(operation + address, 8 if operation == "register" else 60) or (
                operation == "login" and over_limit("account:" + request.POST.get("username", "").casefold(), 15)
            ):
                return HttpResponse("Слишком много попыток. Повторите через 15 минут.", status=429,
                                    headers={"Retry-After": "900", "Cache-Control": "no-store"})
        response = self.get_response(request)
        response["Cache-Control"] = "private, no-store"
        if not path.startswith("/admin"):
            response["Content-Security-Policy"] = ("default-src 'self'; style-src 'self' 'unsafe-inline'; "
                "object-src 'none'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
        return response


class ArchiveConsistency:
    """Не даёт POST-запросам менять учётные данные во время формирования полного снимка."""
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.method == "POST" or request.path == "/verify/":
            from .locking import archive_lock
            with archive_lock():
                return self.get_response(request)
        return self.get_response(request)
