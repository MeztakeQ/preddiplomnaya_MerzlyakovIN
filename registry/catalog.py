"""Единые фильтры доступа. Все подборки строятся поверх текущих полномочий пользователя."""
from django.db.models import Exists, OuterRef, Q, Subquery
from .models import Access, Bookmark, Document, Version


def visible_documents(user):
    """Одна политика видимости для поиска, карточек, экспорта и выдачи файла."""
    active = Document.objects.filter(is_active=True)
    if user.is_superuser:
        return active
    levels = [Document.Level.INTERNAL]
    if user.has_perm("registry.read_official"):
        levels.append(Document.Level.OFFICIAL)
    if user.has_perm("registry.read_confidential"):
        levels.append(Document.Level.CONFIDENTIAL)
    if user.has_perm("registry.read_trade_secret"):
        levels.append(Document.Level.SECRET)
    return active.filter(level__in=levels).filter(
        Q(department__isnull=True) | Q(department__in=user.archive_departments.all()))



def visible_versions(user):
    return Version.objects.filter(is_active=True, document__in=visible_documents(user)).defer("content")


def registry_rows(user, filters):
    latest = Version.objects.filter(document_id=OuterRef("pk"), is_active=True).order_by("-revision")
    rows = visible_documents(user).select_related("department").annotate(
        latest_id=Subquery(latest.values("pk")[:1]),
        revision=Subquery(latest.values("revision")[:1]),
        bookmarked=Exists(Bookmark.objects.filter(user=user, document_id=OuterRef("pk"))),
    )
    state = Access.objects.filter(user=user, version_id=OuterRef("latest_id"))
    rows = rows.annotate(access_state=Subquery(state.values("state")[:1]))
    query = filters.get("q", "").strip()
    if query:
        rows = rows.filter(Q(title__icontains=query) | Q(number__icontains=query))
    if filters.get("level") in Document.Level.values:
        rows = rows.filter(level=filters["level"])
    if filters.get("kind"):
        rows = rows.filter(kind=filters["kind"])
    if filters.get("status") in Access.Status.values:
        rows = rows.filter(access_state=filters["status"])
    if str(filters.get("department", "")).isdigit():
        rows = rows.filter(department_id=filters["department"])
    if filters.get("favorites") == "1":
        rows = rows.filter(bookmarked=True)
    # Название поля сортировки никогда не берётся напрямую из запроса.
    ordering = {"new": "-created", "old": "created", "title": "title", "number": "number"}
    return rows.order_by(ordering.get(filters.get("sort"), "-created"), "pk")
