import secrets
from pathlib import Path

from django.contrib.auth.models import Group, Permission, User
from django.core.management.base import BaseCommand
from django.db import transaction

from registry.models import Document, Version, Department, Access
from registry.views import record
from registry.crypto import protect
from hashlib import sha256
from registry.locking import archive_transaction, mark_changed


class Command(BaseCommand):
    help = "Создать учебные аккаунты и образец PDF. Пароли печатаются только при создании."

    @transaction.atomic
    @archive_transaction
    def handle(self, **options):
        group, _ = Group.objects.get_or_create(name="Архивариусы")
        for name in ["employee", "archivist", "administrator"]:
            user, new = User.objects.get_or_create(username=name)
            if new:
                password = secrets.token_urlsafe(14)
                user.set_password(password)
                user.is_staff = user.is_superuser = name == "administrator"
                user.save()
                if name in ("employee", "archivist"):
                    user.user_permissions.add(Permission.objects.get(codename="read_confidential"))
                    user.user_permissions.add(Permission.objects.get(codename="read_official"))
                if name == "archivist":
                    user.groups.add(group)
                self.stdout.write(f"{name}   {password}")
        department, created = Department.objects.get_or_create(name="Учебная лаборатория")
        employee = User.objects.get(username="employee")
        author = User.objects.get(username="archivist")
        if created:
            department.members.add(employee, author)
        examples = [
            ("МИ-001", "Методика подготовки образцов", "Методика", "method", None),
            ("ПИ-002", "Протокол входного контроля", "Протокол", "protocol", department),
            ("ТО-003", "Отчёт об испытаниях серии А", "Отчёт", "report", department),
            ("КТ-004", "План разработки опытной серии", "Отчёт", "project", department),
            ("ДСП-005", "Порядок работы с оборудованием", "Методика", "method", department),
        ]
        for number, title, kind, filename, owner in examples:
            doc, created = Document.objects.get_or_create(number=number, is_active=True, defaults={
                "title": title, "kind": kind, "department": owner,
                "level": {"КТ-004": "secret", "ПИ-002": "confidential", "ДСП-005": "official"}.get(number, "internal")})
            if not created:
                continue
            data = (Path(__file__).resolve().parents[2] / "sample" / f"{filename}.pdf").read_bytes()
            version = Version.objects.create(document=doc, revision=1, content=protect(data, doc.pk, 1),
                digest=sha256(data).hexdigest(), author=author)
            record(author, version, "Загружена версия")
            mark_changed()
            if number == "ПИ-002":
                Access.objects.create(user=employee, version=version, state=Access.Status.APPROVED)
                record(employee, version, "Подана заявка")
                record(author, version, "Заявка пользователя employee: Одобрена")
            elif number == "ТО-003":
                Access.objects.create(user=employee, version=version)
                record(employee, version, "Подана заявка")
