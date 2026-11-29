"""Повседневные инструменты: личные подборки, избранное, сравнение и контроль целостности."""
import difflib
from hashlib import sha256
from io import BytesIO
from urllib.parse import urlencode
from cryptography.exceptions import InvalidTag
from django import forms
from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.http import HttpResponse
from django.shortcuts import get_object_or_404, redirect
from django.views.decorators.http import require_POST
from pypdf import PdfReader
from .catalog import visible_documents, visible_versions
from .crypto import reveal
from .locking import archive_transaction
from .models import Access, Bookmark, Document, Event, IntegrityRun, SavedView, Version
from .views import is_archivist, page, record

FILTER_KEYS = ("q", "kind", "level", "status", "department", "favorites", "sort")


def clean_filters(source):
    """Сохраняем только известные параметры, а не произвольный адрес перенаправления."""
    return {key: str(source[key])[:180] for key in FILTER_KEYS if source.get(key)}


def saved_views(user):
    return [(item, urlencode(clean_filters(item.filters))) for item in SavedView.objects.filter(user=user)]


@login_required
@require_POST
def bookmark(request, pk):
    document = get_object_or_404(visible_documents(request.user), pk=pk)
    item, created = Bookmark.objects.get_or_create(user=request.user, document=document)
    if not created:
        item.delete()
    messages.success(request, "Добавлено в избранное." if created else "Удалено из избранного.")
    return redirect("detail", document.pk)


@login_required
@require_POST
def save_view(request):
    name = request.POST.get("name", "").strip()
    if not name or len(name) > 60:
        messages.error(request, "Название подборки должно содержать от 1 до 60 символов.")
    elif SavedView.objects.filter(user=request.user).count() >= 12 and not SavedView.objects.filter(user=request.user, name=name).exists():
        messages.error(request, "Можно сохранить до 12 подборок. Сначала удалите ненужную.")
    else:
        SavedView.objects.update_or_create(user=request.user, name=name,
            defaults={"filters": clean_filters(request.POST)})
        messages.success(request, "Подборка сохранена. При открытии применяются ваши актуальные права.")
    return redirect("catalog")


@login_required
@require_POST
def delete_view(request, pk):
    get_object_or_404(SavedView, pk=pk, user=request.user).delete()
    messages.success(request, "Подборка удалена.")
    return redirect("catalog")


def can_read(user, version):
    return is_archivist(user) or Access.objects.filter(user=user, version=version, state="approved").exists()


@login_required
@archive_transaction
def compare_versions(request, pk):
    document = get_object_or_404(visible_documents(request.user), pk=pk)
    versions = list(visible_versions(request.user).filter(document=document))
    allowed = [v for v in versions if can_read(request.user, v)]
    result, error = None, ""
    left, right = request.GET.get("left"), request.GET.get("right")
    if left or right:
        selected = {str(v.pk): v for v in allowed}
        # Нельзя получить текст через сравнение, если разрешено лишь видеть карточку.
        if left not in selected or right not in selected:
            raise PermissionDenied
        try:
            info = []
            for value in (selected[left], selected[right]):
                raw = reveal(value.content, value.document_id, value.revision)
                if sha256(raw).hexdigest() != value.digest:
                    raise ValueError("digest")
                reader = PdfReader(BytesIO(raw))
                texts = []
                for pdf_page in reader.pages[:8]:
                    # Ограничиваем сравнение первыми восемью страницами и 12 000 символов.
                    contents = pdf_page.get_contents()
                    if contents is not None and len(contents.get_data()) > 2 * 1024 * 1024:
                        texts.append("[Сложная страница пропущена]")
                    else:
                        texts.append((pdf_page.extract_text() or "")[:1500])
                info.append({"version": value, "size": len(raw), "pages": len(reader.pages),
                             "text": "\n".join(texts)[:12000]})
            changes = "\n".join(difflib.unified_diff(info[0]["text"].splitlines(), info[1]["text"].splitlines(),
                fromfile=f"Редакция {info[0]['version'].revision}", tofile=f"Редакция {info[1]['version'].revision}", lineterm=""))
            result = {"left": info[0], "right": info[1], "diff": changes,
                      "equal": info[0]["version"].digest == info[1]["version"].digest,
                      "has_text": bool(info[0]["text"].strip() or info[1]["text"].strip())}
            record(request.user, selected[right], "Сравнены версии документа")
        except (InvalidTag, ValueError, TypeError, KeyError, AttributeError, RecursionError) as exc:
            error = "Не удалось проверить или разобрать файл. Запустите контроль целостности."
            record(request.user, selected[right], "Ошибка проверки при сравнении")
    return page(request, "compare.html", doc=document, versions=allowed, result=result, error=error,
                left=left, right=right)


@login_required
@require_POST
@archive_transaction
def check_integrity(request):
    if not request.user.is_superuser:
        raise PermissionDenied
    checked, failures = 0, []
    # iterator не загружает все зашифрованные PDF в память одновременно.
    for version in Version.objects.filter(is_active=True, document__is_active=True).iterator(chunk_size=20):
        checked += 1
        try:
            data = reveal(version.content, version.document_id, version.revision)
            if sha256(data).hexdigest() != version.digest:
                raise ValueError("digest")
        except (InvalidTag, ValueError, TypeError):
            failures.append({"document": version.document_id, "version": version.pk, "revision": version.revision})
    IntegrityRun.objects.create(actor=request.user, checked=checked, failures=failures)
    Event.objects.create(actor=request.user, action=f"Контроль целостности: {checked} версий, ошибок {len(failures)}")
    if failures:
        messages.error(request, f"Обнаружено повреждённых версий: {len(failures)}. Выдача повреждённых файлов блокируется.")
    else:
        messages.success(request, f"Проверено версий: {checked}. Нарушений целостности не обнаружено.")
    return redirect("security_center")
