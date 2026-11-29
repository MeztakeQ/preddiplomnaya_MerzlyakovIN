"""TLS для учебного стенда на Windows/Linux: слушает исключительно loopback."""
import ssl
from wsgiref.simple_server import WSGIRequestHandler, make_server
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.core.wsgi import get_wsgi_application
from registry.local_tls import certificate_info, paths


class SecureHandler(WSGIRequestHandler):
    def get_environ(self):
        environ = super().get_environ()
        environ["HTTPS"] = "on"  # wsgiref формирует wsgi.url_scheme=https; Django проверяет его.
        return environ


class Command(BaseCommand):
    help = "Локальный учебный HTTPS-сервер. Для корпоративного размещения нужен серверный профиль."

    def add_arguments(self, parser):
        parser.add_argument("--port", type=int, default=8443)

    def handle(self, port, **options):
        if not settings.HTTPS_MODE or not settings.LOCAL_TLS:
            raise CommandError("Запустите start_windows.bat --https или python start_local.py --https.")
        if not 1024 <= port <= 65535:
            raise CommandError("Порт должен быть от 1024 до 65535.")
        if not certificate_info().get("valid"):
            raise CommandError("Подготовьте сертификат в разделе «Контроль защиты → HTTPS». Подробнее: SECURITY_V5.md.")
        cert, key = paths()
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key)
        try:
            with make_server("127.0.0.1", port, get_wsgi_application(), handler_class=SecureHandler) as server:
                server.socket = context.wrap_socket(server.socket, server_side=True)
                self.stdout.write(f"Локальный HTTPS: https://localhost:{port}/. Остановка: Ctrl+C.")
                server.serve_forever()
        except KeyboardInterrupt:
            self.stdout.write("Сервер остановлен.")
        except OSError as exc:
            raise CommandError(f"Не удалось открыть HTTPS-порт {port}: {exc}") from exc
