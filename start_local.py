"""Учебный запуск без Docker: отдельное окружение, зависимости и миграции.

Существующие ключи и данные сохраняются. Этот файл использует только стандартную
библиотеку Python; Django устанавливается в собственное окружение проекта.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import venv


ROOT = Path(__file__).resolve().parent
VENV = ROOT / ".venv-archive"


def run(python, *args, extra_env=None):
    """Все дочерние команды используют один интерпретатор и каталог проекта."""
    environment = os.environ.copy()
    environment["PYTHONUTF8"] = "1"
    # Сторонний PYTHONPATH не должен подменять зависимости нового окружения.
    environment.pop("PYTHONPATH", None)
    environment.update(extra_env or {})
    subprocess.run([str(python), *args], cwd=ROOT, env=environment, check=True)


def prepare_environment(reinstall=False):
    python = VENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if not python.exists():
        print("Создаётся отдельное окружение .venv-archive…", flush=True)
        venv.EnvBuilder(with_pip=True).create(VENV)

    requirements = ROOT / "requirements.txt"
    fingerprint = hashlib.sha256(requirements.read_bytes()).hexdigest()
    marker = VENV / ".archive-requirements"
    previous = marker.read_text(encoding="ascii").strip() if marker.exists() else ""
    if reinstall or previous != fingerprint:
        print("Установка зависимостей. При первом запуске нужен интернет…", flush=True)
        arguments = ["-m", "pip", "install", "--disable-pip-version-check", "-r", str(requirements)]
        if reinstall:
            arguments.append("--force-reinstall")
        run(python, *arguments)
        # Записывается только после успешного pip: повторный запуск после ошибки
        # не пропустит установку. Старые .venv и системные пакеты не изменяются.
        marker.write_text(fingerprint, encoding="ascii")
    run(python, "-c", "from sqlcipher3 import dbapi2; "
        "c=dbapi2.connect(':memory:'); "
        "assert c.execute('PRAGMA cipher_version').fetchone(), 'SQLCipher is unavailable'; "
        "c.close()")
    return python


def main():
    parser = argparse.ArgumentParser(description="Локальный запуск защищённого архива")
    parser.add_argument("--demo", action="store_true", help="добавить учебные аккаунты и документы")
    parser.add_argument("--check", action="store_true", help="установка, миграции и проверка без сервера")
    parser.add_argument("--reinstall", action="store_true", help="переустановить зависимости окружения")
    parser.add_argument("--https", action="store_true", help="локальный HTTPS с сертификатом из интерфейса")
    parser.add_argument("--port", type=int, help="локальный порт: HTTP 8000, HTTPS 8443")
    args = parser.parse_args()
    if not (3, 10) <= sys.version_info[:2] < (3, 15):
        parser.error("Нужен Python 3.10–3.14. Рекомендуется Python 3.12 x64.")
    tls_config = {}
    if (ROOT / "local-https.json").exists():
        try:
            tls_config = json.loads((ROOT / "local-https.json").read_text(encoding="utf-8"))
            if not isinstance(tls_config, dict):
                raise ValueError
        except (ValueError, OSError):
            parser.error("Повреждены локальные настройки HTTPS. Проверьте local-https.json; запуск по HTTP автоматически не выполняется.")
    use_https = args.https or tls_config.get("enabled") is True
    port = args.port or (tls_config.get("port", 8443) if use_https else 8000)
    if type(port) is not int or not 1024 <= port <= 65535:
        parser.error("Порт должен быть от 1024 до 65535.")
    # Не переключаем действующую серверную конфигурацию на новую локальную БД.
    if os.environ.get("POSTGRES_DB") or os.environ.get("ARCHIVE_HTTPS") == "1":
        parser.error("Этот запуск предназначен для локального SQLCipher/HTTP. "
                     "Для настроенного PostgreSQL/HTTPS используйте прежний профиль развёртывания.")
    try:
        python = prepare_environment(args.reinstall)
        tls_env = {"ARCHIVE_HTTPS": "1", "ARCHIVE_LOCAL_TLS": "1"} if use_https else {}
        def manage(*command):
            return run(python, "manage.py", *command, extra_env=tls_env)
        manage("migrate", "--noinput")
        manage("check")
        if args.demo:
            manage("demo")
        if args.check:
            print("Проверка завершена. Сервер не запущен.", flush=True)
            return 0
        if not args.demo:
            # Первому администратору пользователь задаёт собственный пароль.
            # На существующей базе новые аккаунты без необходимости не создаются.
            manage("shell", "-c",
                "from django.contrib.auth import get_user_model\n"
                "from django.core.management import call_command\n"
                "if not get_user_model().objects.filter(is_superuser=True, is_active=True).exists():\n"
                "    print('Создайте администратора для первого входа.')\n"
                "    call_command('createsuperuser')\n")
        scheme = "https" if use_https else "http"
        print(f"\nОткройте {scheme}://localhost:{port}/. Остановка: Ctrl+C.", flush=True)
        if use_https:
            manage("collectstatic", "--noinput")
            manage("runhttps", "--port", str(port))
        else:
            manage("runserver", "--insecure", f"127.0.0.1:{port}")
    except subprocess.CalledProcessError as exc:
        print("\nЗапуск остановлен: предыдущая команда завершилась ошибкой. "
              "Сохраните её текст. Инструкция: WINDOWS_START.md.", file=sys.stderr)
        return exc.returncode or 1
    except OSError as exc:
        print(f"Не удалось подготовить запуск: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nСервер остановлен.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
