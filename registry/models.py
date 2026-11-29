"""Модель данных архива. Документы и версии отделены от разрешений и истории операций."""
from django.conf import settings
from django.db import models
from django.utils import timezone
import uuid


class Document(models.Model):
    """Карточка документа. Гриф и подразделение проверяются на сервере при каждом обращении."""
    class Level(models.TextChoices):
        INTERNAL = "internal", "Внутренний"
        OFFICIAL = "official", "Для служебного пользования"
        CONFIDENTIAL = "confidential", "Конфиденциально"
        SECRET = "secret", "Коммерческая тайна"

    level = models.CharField("Гриф доступа", max_length=15, choices=Level, default=Level.INTERNAL)
    department = models.ForeignKey("Department", on_delete=models.PROTECT, null=True, blank=True,
                                   verbose_name="Подразделение", related_name="documents")
    # При восстановлении снимка более новые записи скрываются, а не уничтожаются.
    is_active = models.BooleanField("В текущем состоянии архива", default=True)
    number = models.CharField("Регистрационный номер", max_length=40)
    title = models.CharField("Название документа", max_length=180)
    kind = models.CharField("Вид документа", max_length=30, choices=[
        ("Методика", "Методика"), ("Протокол", "Протокол"), ("Отчёт", "Отчёт")])
    created = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created"]
        permissions = [
            ("read_official", "Допуск к документам для служебного пользования"),
            ("read_confidential", "Допуск к конфиденциальным документам"),
            ("read_trade_secret", "Допуск к коммерческой тайне"),
        ]
        constraints = [models.CheckConstraint(
            condition=models.Q(level="internal") | models.Q(department__isnull=False),
            name="restricted_documents_have_owner"), models.UniqueConstraint(
                fields=["number"], condition=models.Q(is_active=True), name="unique_active_number")]


class Version(models.Model):
    """Зашифрованная редакция; номера не используются повторно даже после отката."""
    is_active = models.BooleanField(default=True)
    document = models.ForeignKey(Document, on_delete=models.PROTECT, related_name="versions")
    revision = models.PositiveIntegerField()
    content = models.BinaryField()
    digest = models.CharField(max_length=64)
    author = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    created = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["document", "revision"], name="unique_revision")]
        ordering = ["-revision"]


class Access(models.Model):
    class Status(models.TextChoices):
        PENDING = "pending", "На рассмотрении"
        APPROVED = "approved", "Одобрена"
        DENIED = "denied", "Отклонена"
        REVOKED = "revoked", "Отозвана"

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT)
    version = models.ForeignKey(Version, on_delete=models.PROTECT)
    state = models.CharField(max_length=12, choices=Status, default=Status.PENDING)
    updated = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["user", "version"], name="unique_request")]
        ordering = ["-updated"]


class Event(models.Model):
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.PROTECT, null=True)
    version = models.ForeignKey(Version, on_delete=models.PROTECT, null=True)
    action = models.CharField(max_length=160)
    created = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-id"]


class Department(models.Model):
    name = models.CharField("Название", max_length=120, unique=True)
    members = models.ManyToManyField(settings.AUTH_USER_MODEL, related_name="archive_departments",
                                     verbose_name="Сотрудники", blank=True)

    class Meta:
        verbose_name = "подразделение"
        verbose_name_plural = "подразделения"

    def __str__(self):
        return self.name

class Enrollment(models.Model):
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    source = models.CharField(max_length=10, default="request", choices=[
        ("request", "Заявка пользователя"), ("admin", "Создан администратором")])
    requested_department = models.CharField("Желаемое подразделение", max_length=120)
    state = models.CharField(max_length=10, choices=[("pending", "На проверке"), ("approved", "Одобрена"),
                                                    ("denied", "Отклонена")], default="pending")
    created = models.DateTimeField(auto_now_add=True)
    reviewed_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.PROTECT,
                                    related_name="reviewed_enrollments")
    reviewed_at = models.DateTimeField(null=True)


class AttemptBucket(models.Model):
    token = models.CharField(max_length=64, unique=True)
    attempts = models.PositiveIntegerField(default=0)
    starts = models.DateTimeField()


class AdminFactor(models.Model):
    """TOTP всех пользователей; имя таблицы сохранено для совместимости с 0.4."""
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    secret = models.BinaryField()
    confirmed = models.BooleanField(default=False)
    last_step = models.BigIntegerField(default=-1)
    generation = models.UUIDField(default=uuid.uuid4, editable=False)
    started = models.DateTimeField(default=timezone.now)


class RecoveryCode(models.Model):
    factor = models.ForeignKey(AdminFactor, on_delete=models.CASCADE, related_name="recovery_codes")
    digest = models.CharField(max_length=64)
    used_at = models.DateTimeField(null=True)


class SecurityPolicy(models.Model):
    """Строка pk=1: политика приложения дополняет обязательные настройки среды."""
    mfa_scope = models.CharField(max_length=10, default="optional", choices=[
        ("optional", "По желанию"), ("admins", "Для администраторов"), ("all", "Для всех пользователей")])
    updated = models.DateTimeField(auto_now=True)
    updated_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.PROTECT)


class SecurityProfile(models.Model):
    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    session_epoch = models.UUIDField(default=uuid.uuid4, editable=False)
    must_change_password = models.BooleanField(default=False)


class UserSession(models.Model):
    """В интерфейс передаётся UUID записи, а не секретный ключ cookie сеанса."""
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    session = models.OneToOneField("sessions.Session", on_delete=models.CASCADE)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    address = models.GenericIPAddressField(null=True)
    agent = models.CharField(max_length=240, blank=True)
    created = models.DateTimeField(auto_now_add=True)
    last_seen = models.DateTimeField(auto_now_add=True)


class SecurityScan(models.Model):
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.PROTECT)
    created = models.DateTimeField(auto_now_add=True)
    checks = models.JSONField(default=list)

    class Meta:
        ordering = ["-created"]


class ArchiveState(models.Model):
    """Единственная строка блокировки и номер состояния для защиты от устаревших форм."""
    database_id = models.UUIDField(default=uuid.uuid4, editable=False)
    sequence = models.PositiveBigIntegerField(default=0)
    restored_from = models.UUIDField(null=True, blank=True)
    updated = models.DateTimeField(auto_now=True)


class Backup(models.Model):
    """Зашифрованный переносимый снимок. Ключи в файл копии не включаются."""
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    label = models.CharField(max_length=100)
    kind = models.CharField(max_length=16, choices=[("manual", "Ручная"),
        ("automatic", "По расписанию"), ("safety", "Перед восстановлением"), ("import", "Импорт")])
    created = models.DateTimeField(auto_now_add=True)
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.PROTECT)
    payload = models.BinaryField()
    size = models.PositiveBigIntegerField()
    digest = models.CharField(max_length=64)
    documents = models.PositiveIntegerField()
    versions = models.PositiveIntegerField()
    verified_at = models.DateTimeField(null=True)
    status = models.CharField(max_length=12, default="ready", choices=[
        ("ready", "Готова"), ("verified", "Проверена"), ("damaged", "Ошибка проверки")])

    class Meta:
        ordering = ["-created"]


class BackupEvent(models.Model):
    """История копирования не откатывается при переключении состояния архива."""
    backup = models.ForeignKey(Backup, null=True, on_delete=models.PROTECT)
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.PROTECT)
    action = models.CharField(max_length=120)
    detail = models.CharField(max_length=240, blank=True)
    success = models.BooleanField(default=True)
    created = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-id"]


class Bookmark(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    document = models.ForeignKey(Document, on_delete=models.CASCADE)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["user", "document"], name="unique_bookmark")]


class SavedView(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    name = models.CharField("Название подборки", max_length=60)
    filters = models.JSONField(default=dict)

    class Meta:
        ordering = ["name"]
        constraints = [models.UniqueConstraint(fields=["user", "name"], name="unique_saved_view")]


class IntegrityRun(models.Model):
    actor = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.PROTECT)
    created = models.DateTimeField(auto_now_add=True)
    checked = models.PositiveIntegerField()
    failures = models.JSONField(default=list)

    class Meta:
        ordering = ["-id"]
