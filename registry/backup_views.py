"""Административные операции с копиями: только superuser, POST + CSRF и повторный пароль."""
from io import BytesIO
from django import forms
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db.models import Sum
from django.http import FileResponse, HttpResponse
from django.shortcuts import get_object_or_404, redirect
from django.views.decorators.http import require_POST
from . import backups
from .middleware import over_limit
from .models import ArchiveState, Backup, BackupEvent, Document, Version
from .views import page


def require_admin(request):
    if not request.user.is_superuser:
        raise PermissionDenied


class BackupForm(forms.Form):
    label = forms.CharField(label="Название копии", max_length=100,
        widget=forms.TextInput(attrs={"placeholder": "Например: перед обновлением регламентов"}))


class SensitiveActionForm(forms.Form):
    password = forms.CharField(label="Ваш текущий пароль", max_length=256,
        widget=forms.PasswordInput(attrs={"autocomplete": "current-password"}))


class RestoreForm(SensitiveActionForm):
    sequence = forms.IntegerField(widget=forms.HiddenInput)
    acknowledge = forms.BooleanField(label="Понимаю: документы переключатся на выбранную копию, а заявки на выдачу будут отозваны.")


class ImportForm(BackupForm):
    file = forms.FileField(label="Файл резервной копии .earc",
        widget=forms.FileInput(attrs={"accept": ".earc"}))


def confirm_password(request, form):
    if over_limit(f"backup-password:{request.user.pk}", 8):
        form.add_error("password", "Слишком много попыток. Повторите через 15 минут.")
        return False
    if not request.user.check_password(form.cleaned_data["password"]):
        form.add_error("password", "Пароль не подошёл.")
        backups.log_backup(request.user, "Отказ подтверждения операции с копией", success=False)
        return False
    # Успешная проверка сбрасывает счётчик: администратор может последовательно скачать несколько копий.
    from django.utils.crypto import salted_hmac
    from .models import AttemptBucket
    token = salted_hmac("archive-throttle", f"backup-password:{request.user.pk}").hexdigest()
    AttemptBucket.objects.filter(token=token).delete()
    return True


@login_required
def backup_list(request):
    require_admin(request)
    rows = Backup.objects.defer("payload").select_related("actor")
    state, _ = ArchiveState.objects.get_or_create(pk=1)
    return page(request, "backups.html", rows=Paginator(rows, 12).get_page(request.GET.get("page")),
        count=rows.count(), storage=rows.aggregate(total=Sum("size"))["total"] or 0,
        latest=rows.first(), current=state, form=BackupForm(), import_form=ImportForm(),
        history=Paginator(BackupEvent.objects.select_related("actor", "backup").defer("backup__payload"), 15).get_page(request.GET.get("history")))


@login_required
@require_POST
def backup_create(request):
    require_admin(request)
    form = BackupForm(request.POST)
    if form.is_valid():
        try:
            item = backups.create_backup(request.user, form.cleaned_data["label"])
        except backups.BackupError as exc:
            backups.log_backup(request.user, "Ошибка создания копии", detail=str(exc), success=False)
            messages.error(request, str(exc))
        else:
            messages.success(request, "Копия создана. Подлинность контейнера и целостность файлов проверены.")
            return redirect("backup_detail", item.pk)
    else:
        messages.error(request, "Укажите название копии длиной до 100 символов.")
    return redirect("backups")


@login_required
def backup_detail(request, pk):
    require_admin(request)
    item = get_object_or_404(Backup.objects.defer("payload").select_related("actor"), pk=pk)
    state, _ = ArchiveState.objects.get_or_create(pk=1)
    error, preview = "", None
    try:
        data = backups.read_backup(item)
        index = backups.validate_contents(data, current_database=True)
        now = set(Document.objects.filter(is_active=True).values_list("pk", flat=True))
        target = set(data["active_documents"])
        preview = {"shown": len(target - now), "hidden": len(now - target),
            "versions": len(data["active_versions"]), "documents": len(target),
            "names": [index["registry.document", key]["title"] for key in data["active_documents"][:8]]}
    except backups.BackupError as exc:
        error = str(exc)
    return page(request, "backup_detail.html", item=item, preview=preview, error=error,
        restore_form=RestoreForm(initial={"sequence": state.sequence}), download_form=SensitiveActionForm(),
        is_current=state.restored_from == item.pk)


@login_required
@require_POST
def backup_restore(request, pk):
    require_admin(request)
    item = get_object_or_404(Backup, pk=pk)
    form = RestoreForm(request.POST)
    if form.is_valid() and confirm_password(request, form):
        try:
            backups.restore_backup(item, request.user, form.cleaned_data["sequence"])
        except backups.BackupError as exc:
            backups.log_backup(request.user, "Восстановление не выполнено", item, str(exc), success=False)
            messages.error(request, str(exc))
        else:
            messages.success(request, "Состояние восстановлено. Создана страховочная копия; текущие права, грифы, подразделения и журнал сохранены.")
            return redirect("backups")
    else:
        messages.error(request, "Операция не подтверждена. Проверьте пароль и отметку согласия; после нескольких попыток подождите 15 минут.")
    return redirect("backup_detail", item.pk)


@login_required
@require_POST
def backup_download(request, pk):
    require_admin(request)
    item = get_object_or_404(Backup, pk=pk)
    form = SensitiveActionForm(request.POST)
    if not form.is_valid() or not confirm_password(request, form):
        messages.error(request, "Для скачивания нужен текущий пароль администратора. После нескольких попыток подождите 15 минут.")
        return redirect("backup_detail", item.pk)
    try:
        backups.read_backup(item)
    except backups.BackupError as exc:
        backups.log_backup(request.user, "Скачивание повреждённой копии отклонено", item, str(exc), False)
        messages.error(request, str(exc))
        return redirect("backup_detail", item.pk)
    backups.log_backup(request.user, "Скачана резервная копия", item)
    response = FileResponse(BytesIO(bytes(item.payload)), as_attachment=True,
        filename=f"archive-{item.created:%Y%m%d-%H%M}-{str(item.pk)[:8]}.earc", content_type="application/octet-stream")
    response["Cache-Control"] = "private, no-store"
    return response


@login_required
@require_POST
def backup_verify(request, pk):
    require_admin(request)
    item = get_object_or_404(Backup, pk=pk)
    try:
        backups.verify_backup(item, request.user)
    except backups.BackupError as exc:
        item.status = "damaged"
        item.save(update_fields=["status"])
        backups.log_backup(request.user, "Ошибка проверки копии", item, str(exc), False)
        messages.error(request, str(exc))
    else:
        messages.success(request, "Проверка завершена: контейнер и все активные версии целы.")
    return redirect("backup_detail", item.pk)


@login_required
@require_POST
def backup_import(request):
    require_admin(request)
    form = ImportForm(request.POST, request.FILES)
    if form.is_valid():
        try:
            item = backups.import_backup(request.user, form.cleaned_data["file"].read(), form.cleaned_data["label"])
        except backups.BackupError as exc:
            backups.log_backup(request.user, "Импорт копии отклонён", detail=str(exc), success=False)
            messages.error(request, str(exc))
        else:
            messages.success(request, "Копия импортирована и проверена. Архив пока не изменён.")
            return redirect("backup_detail", item.pk)
    else:
        messages.error(request, "Укажите название и файл .earc допустимого размера.")
    return redirect("backups")
