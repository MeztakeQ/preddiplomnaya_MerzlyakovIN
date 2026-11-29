"""Переносимые шифрованные копии и атомарное переключение состояния архива.

Веб-восстановление меняет документы и версии, сохраняя текущие учётные записи,
допуски и аудит. Полное аварийное восстановление выполняется отдельной командой
в НОВУЮ базу. Поэтому откат документа не возвращает уволенному сотруднику права.
"""
import base64
import gzip
import io
import json
import os
from hashlib import sha256
from itertools import chain
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from django.conf import settings
from django.contrib.auth.models import Group, User
from django.core import serializers
from django.db.models import Sum
from django.utils import timezone

from .crypto import archive_key, reveal
from .locking import archive_lock
from .models import (Access, AdminFactor, ArchiveState, Backup, BackupEvent, Bookmark,
                     Department, Document, Enrollment, Event, IntegrityRun, SavedView, Version,
                     RecoveryCode, SecurityPolicy, SecurityProfile, SecurityScan)

MAGIC = b"SECURE-ARCHIVE-BACKUP\x00\x01"
SCHEMA = "archive-v5.1"
DATA_MODELS = (Group, User, Department, Document, Version, Access, Event,
               Enrollment, AdminFactor, RecoveryCode, SecurityPolicy, SecurityProfile,
               Bookmark, SavedView, IntegrityRun, SecurityScan)
MODEL_NAMES = {m._meta.label_lower for m in DATA_MODELS}


class BackupError(Exception):
    """Ожидаемая ошибка операции; текст безопасен для показа администратору."""


class LimitedText(io.StringIO):
    """Останавливает экспорт до неограниченного расхода памяти."""
    def __init__(self):
        super().__init__()
        self.bytes_written = 0

    def write(self, value):
        self.bytes_written += len(value.encode("utf-8"))
        if self.bytes_written > settings.ARCHIVE_BACKUP_MAX_BYTES:
            raise BackupError("Копия превышает установленный лимит. Используйте резервирование СУБД.")
        return super().write(value)


def backup_key():
    # Разные контексты HKDF отделяют ключ копий от ключа базы и PDF.
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"archive:portable-backup:v1").derive(archive_key())


def log_backup(actor, action, backup=None, detail="", success=True):
    BackupEvent.objects.create(actor=actor, backup=backup, action=action,
                               detail=detail[:240], success=success)
    Event.objects.create(actor=actor, action=(action + (": " + detail if detail else ""))[:160])


def build_payload(state):
    stream = LimitedText()
    # Natural keys сохраняют связи с пользователями и разрешениями после миграции в новую базу.
    objects = chain.from_iterable(model.objects.order_by("pk").iterator() for model in DATA_MODELS)
    serializers.serialize("json", objects, stream=stream, use_natural_foreign_keys=True)
    return {"schema": SCHEMA, "database_id": str(state.database_id),
            "created": timezone.now().isoformat(),
            "active_documents": list(Document.objects.filter(is_active=True).values_list("pk", flat=True)),
            "active_versions": list(Version.objects.filter(is_active=True, document__is_active=True).values_list("pk", flat=True)),
            "fixture": json.loads(stream.getvalue())}


def encode_payload(data):
    raw = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode()
    if len(raw) > settings.ARCHIVE_BACKUP_MAX_BYTES:
        raise BackupError("Снимок слишком велик для веб-копирования; используйте резервирование СУБД.")
    nonce = os.urandom(12)
    # Заголовок включён в AAD: подмена версии формата нарушит проверку подлинности.
    return MAGIC + nonce + AESGCM(backup_key()).encrypt(nonce, gzip.compress(raw), MAGIC)


def decode_payload(blob):
    try:
        blob = bytes(blob)
        if len(blob) > settings.ARCHIVE_BACKUP_MAX_BYTES or not blob.startswith(MAGIC):
            raise BackupError("Неподдерживаемый формат или размер копии.")
        body = blob[len(MAGIC):]
        compressed = AESGCM(backup_key()).decrypt(body[:12], body[12:], MAGIC)
        # Ограничение распакованного размера защищает от чрезмерного расхода памяти.
        with gzip.GzipFile(fileobj=io.BytesIO(compressed)) as stream:
            raw = stream.read(settings.ARCHIVE_BACKUP_MAX_BYTES + 1)
        if len(raw) > settings.ARCHIVE_BACKUP_MAX_BYTES:
            raise BackupError("Распакованная копия превышает допустимый размер.")
        data = json.loads(raw)
        if data.get("schema") not in ("archive-v4.1", "archive-v5.0", SCHEMA):
            raise BackupError("Версия схемы копии не подходит к этой версии приложения.")
        UUID(data["database_id"])
        _index(data)
        return data
    except BackupError:
        raise
    except (InvalidTag, ValueError, TypeError, KeyError, AttributeError, OSError, EOFError) as exc:
        raise BackupError("Копия повреждена либо создана с другим ключом шифрования.") from exc


def _index(data):
    """Не используем pickle и не распаковываем пути из файла — только разрешённые JSON-модели."""
    if not isinstance(data.get("fixture"), list):
        raise BackupError("В копии отсутствует набор данных.")
    result = {}
    for item in data["fixture"]:
        if (item["model"] not in MODEL_NAMES or type(item["pk"]) is not int or item["pk"] < 1
                or not isinstance(item["fields"], dict)):
            raise BackupError("Структура копии не соответствует приложению.")
        key = (item["model"], item["pk"])
        if key in result:
            raise BackupError("В копии повторяются идентификаторы записей.")
        result[key] = item["fields"]
    for field, model in [("active_documents", "registry.document"), ("active_versions", "registry.version")]:
        values = data[field]
        if not isinstance(values, list) or len(values) != len(set(values)):
            raise BackupError("Некорректный состав снимка.")
        if any(type(pk) is not int or (model, pk) not in result for pk in values):
            raise BackupError("В копии отсутствуют необходимые записи.")
    return result


def validate_contents(data, current_database=False):
    index = _index(data)
    documents = set(data["active_documents"])
    numbers, version_pairs, covered = set(), set(), set()
    for pk in documents:
        fields = index["registry.document", pk]
        if fields["number"] in numbers or fields["level"] not in Document.Level.values:
            raise BackupError("Номер или гриф документа в копии некорректен.")
        numbers.add(fields["number"])
        if fields["level"] != "internal" and not fields["department"]:
            raise BackupError("В копии отсутствует подразделение закрытого документа.")
        if current_database:
            if not Document.objects.filter(pk=pk).exists():
                raise BackupError("Копия требует аварийного восстановления в новую базу командой restore_archive_system.")
    for pk in data["active_versions"]:
        fields = index["registry.version", pk]
        pair = (fields["document"], fields["revision"])
        if pair[0] not in documents or pair in version_pairs:
            raise BackupError("Нарушены связи редакций с документами.")
        covered.add(pair[0]); version_pairs.add(pair)
        try:
            content = base64.b64decode(fields["content"], validate=True)
            plain = reveal(content, *pair)
            if sha256(plain).hexdigest() != fields["digest"]:
                raise ValueError("digest")
        except (InvalidTag, ValueError, TypeError) as exc:
            raise BackupError(f"Версия #{pk} не прошла проверку целостности.") from exc
        if current_database and not Version.objects.filter(pk=pk, document_id=pair[0], revision=pair[1]).exists():
            raise BackupError("Не найдены исходные версии. Используйте полное аварийное восстановление.")
    if covered != documents:
        raise BackupError("В копии есть документ без версии.")
    return index


def _store(actor, label, kind, data, blob, verified=False):
    if len(blob) > settings.ARCHIVE_BACKUP_MAX_BYTES:
        raise BackupError("Размер контейнера превышает лимит веб-копирования.")
    used = Backup.objects.aggregate(total=Sum("size"))["total"] or 0
    if used + len(blob) > settings.ARCHIVE_BACKUP_QUOTA_BYTES:
        raise BackupError("Хранилище копий заполнено. Администратору нужно увеличить квоту или перенести копии.")
    item = Backup.objects.create(actor=actor, label=label[:100], kind=kind, payload=blob,
        size=len(blob), digest=sha256(blob).hexdigest(), documents=len(data["active_documents"]),
        versions=len(data["active_versions"]), verified_at=timezone.now() if verified else None,
        status="verified" if verified else "ready")
    log_backup(actor, "Создана резервная копия", item, item.label)
    return item


def create_backup(actor, label, kind="manual", verify=True):
    with archive_lock() as state:
        data = build_payload(state)
        if verify:
            validate_contents(data)
        return _store(actor, label, kind, data, encode_payload(data), verified=verify)


def read_backup(item):
    blob = bytes(item.payload)
    if sha256(blob).hexdigest() != item.digest:
        raise BackupError("Контрольная сумма файла копии не совпадает.")
    return decode_payload(blob)


def verify_backup(item, actor):
    data = read_backup(item)
    validate_contents(data)
    item.status, item.verified_at = "verified", timezone.now()
    item.save(update_fields=["status", "verified_at"])
    log_backup(actor, "Копия проверена", item, "Подлинность контейнера, связи и файлы подтверждены")
    return data


def import_backup(actor, blob, label):
    with archive_lock() as state:
        data = decode_payload(blob)
        if data["database_id"] != str(state.database_id):
            raise BackupError("Копия другой базы: восстановите её отдельно командой restore_archive_system.")
        validate_contents(data, current_database=True)
        return _store(actor, label, "import", data, bytes(blob), verified=True)


def restore_backup(item, actor, expected_sequence):
    """Полная смена активного набора — в одной транзакции, с автоматической страховочной копией."""
    with archive_lock() as state:
        if state.sequence != expected_sequence:
            raise BackupError("Архив изменился после открытия формы. Обновите страницу и проверьте состав снова.")
        data = read_backup(item)
        if data["database_id"] != str(state.database_id):
            raise BackupError("Нельзя переключиться на копию другой базы.")
        index = validate_contents(data, current_database=True)
        # Даже повреждённое текущее содержимое сохраняем перед исправлением из исправной копии.
        safety = create_backup(actor, "Перед восстановлением: " + item.label, "safety", verify=False)
        Document.objects.update(is_active=False)
        Version.objects.update(is_active=False)
        for pk in data["active_documents"]:
            f = index["registry.document", pk]
            # Классификация и владелец остаются текущими: старый снимок не должен понижать гриф.
            Document.objects.filter(pk=pk).update(is_active=True, number=f["number"], title=f["title"],
                kind=f["kind"])
        for pk in data["active_versions"]:
            f = index["registry.version", pk]
            Version.objects.filter(pk=pk).update(is_active=True,
                content=base64.b64decode(f["content"]), digest=f["digest"])
        # Ранее выданные разрешения не должны оживать вместе со старым состоянием.
        revoked = Access.objects.filter(state__in=["approved", "pending"]).update(
            state="revoked", updated=timezone.now())
        state.sequence += 1
        state.restored_from = item.pk
        state.save()
        log_backup(actor, "Восстановлено состояние архива", item,
                   f"Отозвано заявок: {revoked}. Страховочная копия: {safety.pk}")
        return safety
