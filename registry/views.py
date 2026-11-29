"""HTTP-обработчики архива: карточки, версии, согласование, выдача и журнал событий."""
from hashlib import sha256
from cryptography.exceptions import InvalidTag
from .crypto import protect, reveal

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.db import transaction
from django.core.paginator import Paginator
from django.utils import timezone
from .catalog import visible_documents, visible_versions, registry_rows
from django.http import FileResponse, HttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST
from io import BytesIO

from .forms import RegistrationForm, UploadForm
from .models import Access, Department, Document, Event, Version
from .locking import archive_transaction, mark_changed


def is_archivist(user):
    return user.is_superuser or user.groups.filter(name="Архивариусы").exists()


def require_archivist(user):
    if not is_archivist(user):
        raise PermissionDenied


def page(request, template, **values):
    return render(request, template, {"archivist": is_archivist(request.user), **values})


def record(user, version, action):
    """Записываем события на сервере: скрытая кнопка сама по себе не является защитой."""
    Event.objects.create(actor=user, version=version, action=action)


@login_required
@archive_transaction
def catalog(request):
    from .workspace import saved_views, clean_filters
    from .models import ArchiveState
    available = visible_documents(request.user)
    rows = registry_rows(request.user, request.GET)
    requests = Access.objects.filter(version__is_active=True, version__document__in=available)
    if not is_archivist(request.user):
        requests = requests.filter(user=request.user)
    filters = request.GET.copy()
    filters.pop("page", None)
    return page(request, "catalog.html", documents=Paginator(rows, 15).get_page(request.GET.get("page")),
                total=available.count(), pending=requests.filter(state="pending").count(),
                granted=requests.filter(state="approved").count(), filters=filters.urlencode(),
                query=request.GET.get("q", ""), kind=request.GET.get("kind", ""),
                level=request.GET.get("level", ""), levels=Document.Level.choices,
                status=request.GET.get("status", ""), states=Access.Status.choices,
                kinds=Document._meta.get_field("kind").choices,
                saved_views=saved_views(request.user), filter_values=clean_filters(request.GET),
                favorites=request.GET.get("favorites") == "1", sort=request.GET.get("sort", "new"),
                departments=(Department.objects.all()
                    if request.user.is_superuser else request.user.archive_departments.all()),
                department=request.GET.get("department", ""), archive_state=ArchiveState.objects.get(pk=1))


@login_required
@archive_transaction
def detail(request, pk):
    document = get_object_or_404(visible_documents(request.user), pk=pk)
    current = document.versions.filter(is_active=True).defer("content").first()
    record(request.user, current, "Открыта карточка")
    states = {a.version_id: a for a in Access.objects.filter(user=request.user, version__document=document)}
    versions = document.versions.filter(is_active=True).defer("content").select_related("author")
    from .models import Bookmark
    return page(request, "detail.html", doc=document, rows=[(v, states.get(v.pk)) for v in versions],
                bookmarked=Bookmark.objects.filter(user=request.user, document=document).exists())


@login_required
@archive_transaction
def upload(request, pk=None):
    require_archivist(request.user)
    document = get_object_or_404(visible_documents(request.user), pk=pk) if pk else None
    form_type = UploadForm if document else RegistrationForm
    form = form_type(request.POST or None, request.FILES or None, **({} if document else {"user": request.user}))
    if request.method == "POST" and form.is_valid():
        with transaction.atomic():
            document = Document.objects.select_for_update().get(pk=pk) if pk else form.save()
            previous = document.versions.values_list("revision", flat=True).first() or 0
            data = form.cleaned_data["file"]
            # Нумерация учитывает и версии других снимков: старый URL никогда не станет новым файлом.
            version = Version.objects.create(document=document, revision=previous + 1,
                content=protect(data, document.pk, previous + 1), digest=sha256(data).hexdigest(), author=request.user)
            record(request.user, version, "Загружена версия")
            mark_changed()
        messages.success(request, "Версия зарегистрирована.")
        return redirect("detail", document.pk)
    return page(request, "form.html", form=form, doc=document)


@login_required
@require_POST
@archive_transaction
def apply(request, pk):
    version = get_object_or_404(visible_versions(request.user), pk=pk)
    with transaction.atomic():
        item, new = Access.objects.select_for_update().get_or_create(user=request.user, version=version)
        if new or item.state in (Access.Status.DENIED, Access.Status.REVOKED):
            item.state = Access.Status.PENDING
            item.save()
            record(request.user, version, "Подана заявка")
    messages.success(request, "Заявка учтена. Решение появится в разделе «Мои заявки».")
    return redirect("detail", version.document_id)


@login_required
def requests_list(request):
    rows = Access.objects.filter(version__is_active=True, version__document__in=visible_documents(request.user)).select_related("user", "version__document").defer("version__content")
    if not is_archivist(request.user):
        rows = rows.filter(user=request.user)
    state = request.GET.get("state", "")
    if state in Access.Status.values:
        rows = rows.filter(state=state)
    return page(request, "requests.html", rows=rows, state=state, states=Access.Status.choices)


@login_required
@require_POST
@transaction.atomic
@archive_transaction
def decide(request, pk, action):
    require_archivist(request.user)
    item = get_object_or_404(Access.objects.select_for_update().filter(version__is_active=True, version__document__in=visible_documents(request.user)), pk=pk)
    allowed = {"approve": ("pending", "approved"), "deny": ("pending", "denied"),
               "revoke": ("approved", "revoked")}
    if action not in allowed or item.state != allowed[action][0]:
        return HttpResponse("Статус заявки уже изменился.", status=409)
    item.state = allowed[action][1]
    item.save()
    record(request.user, item.version, f"Заявка пользователя {item.user.username}: {item.get_state_display()}")
    messages.success(request, f"Заявка: {item.get_state_display()}.")
    return redirect("requests")


@login_required
@archive_transaction
def download(request, pk):
    from django.http import Http404
    version = visible_versions(request.user).filter(pk=pk).first()
    if version is None:
        blocked = Version.objects.only("pk").filter(pk=pk).first()
        if blocked:
            record(request.user, blocked, "Отказ в доступе по грифу или подразделению")
        # Ответ вместо исключения сохраняет запись аудита внутри общей транзакции.
        return render(request, "404.html", status=404)
    if not is_archivist(request.user) and not Access.objects.filter(
        version=version, user=request.user, state=Access.Status.APPROVED
    ).exists():
        record(request.user, version, "Отказ в скачивании")
        return render(request, "403.html", status=403)
    try:
        data = reveal(version.content, version.document_id, version.revision)
    except (InvalidTag, ValueError):
        record(request.user, version, "Ошибка целостности")
        return HttpResponse("Проверка подлинности файла не пройдена.", status=409)
    if sha256(data).hexdigest() != version.digest:
        record(request.user, version, "Ошибка целостности")
        return HttpResponse("Проверка целостности не пройдена.", status=409)
    record(request.user, version, "Файл выдан")
    response = FileResponse(BytesIO(data), as_attachment=True, filename=f"document-{version.document_id}-v{version.revision}.pdf",
                            content_type="application/pdf")
    response["Cache-Control"] = "private, no-store"
    return response


@login_required
def journal(request):
    require_archivist(request.user)
    rows = Event.objects.select_related("actor", "version__document").defer("version__content")
    if not request.user.is_superuser:
        rows = rows.filter(version__document__in=visible_documents(request.user))
    query = request.GET.get("q", "").strip()
    if query:
        from django.db.models import Q
        rows = rows.filter(Q(actor__username__icontains=query) | Q(action__icontains=query) |
                           Q(version__document__number__icontains=query))
    return page(request, "journal.html", rows=Paginator(rows, 50).get_page(request.GET.get("page")), query=query)


@login_required
@archive_transaction
def export_registry(request):
    from openpyxl import Workbook
    from openpyxl.cell import WriteOnlyCell

    book = Workbook(write_only=True)
    sheet = book.create_sheet("Реестр")
    sheet.append(["Регистрационный номер", "Название", "Вид", "Подразделение", "Гриф", "Версия"])
    for doc in registry_rows(request.user, request.GET).iterator():
        cells = []
        for value in [doc.number, doc.title, doc.kind, str(doc.department or "Общий архив"), doc.get_level_display()]:
            cell = WriteOnlyCell(sheet, value=value)
            cell.data_type = "s"
            cells.append(cell)
        sheet.append([*cells, doc.revision])
    buffer = BytesIO()
    book.save(buffer)
    buffer.seek(0)
    record(request.user, None, "Выгружен реестр XLSX")
    return FileResponse(buffer, as_attachment=True, filename="registry.xlsx")


@login_required
def receipt(request, pk):
    from docx import Document as WordDocument

    require_archivist(request.user)
    event = get_object_or_404(Event.objects.select_related("actor", "version__document").defer("version__content"),
                              pk=pk, action="Файл выдан", version__document__in=visible_documents(request.user))
    version = event.version
    doc = version.document
    report = WordDocument()
    report.add_heading("Акт выдачи электронной копии", 0)
    report.add_paragraph(f"Акт № {event.pk} · {timezone.localtime(event.created):%d.%m.%Y %H:%M} (МСК)")
    for label, value in [("Документ", doc.title), ("Регистрационный номер", doc.number),
                         ("Версия", version.revision), ("Получатель", event.actor.username),
                         ("Подразделение документа", doc.department or "Общий архив"),
                         ("Контрольная сумма SHA-256", version.digest)]:
        report.add_paragraph(f"{label}: {value}")
    buffer = BytesIO()
    report.save(buffer)
    buffer.seek(0)
    return FileResponse(buffer, as_attachment=True, filename=f"receipt-{event.pk}.docx")


@login_required
def my_access(request):
    departments = request.user.archive_departments.order_by("name")
    return page(request, "my_access.html", departments=departments,
                official=request.user.has_perm("registry.read_official"),
                confidential=request.user.has_perm("registry.read_confidential"),
                secret=request.user.has_perm("registry.read_trade_secret"))
