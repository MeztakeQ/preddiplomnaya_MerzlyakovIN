from django.contrib import admin
from .models import Department


@admin.register(Department)
class DepartmentAdmin(admin.ModelAdmin):
    search_fields = ["name"]
    filter_horizontal = ["members"]

from .models import Document


@admin.register(Document)
class DocumentAdmin(admin.ModelAdmin):
    list_display = ["number", "title", "level", "department"]
    list_filter = ["level", "department", "kind"]
    search_fields = ["title", "number"]
    exclude = ["is_active"]

    def get_queryset(self, request):
        return super().get_queryset(request).filter(is_active=True)

    def save_model(self, request, obj, form, change):
        from .locking import mark_changed
        from .models import Event
        super().save_model(request, obj, form, change)
        mark_changed()
        Event.objects.create(actor=request.user, action=f"Изменена карточка {obj.number}"[:160])

    def has_add_permission(self, request):
        return False  # Форма архива одновременно создаёт карточку и первую зашифрованную версию.

    def has_module_permission(self, request):
        return request.user.is_superuser

    def has_view_permission(self, request, obj=None):
        return request.user.is_superuser

    def has_change_permission(self, request, obj=None):
        return request.user.is_superuser

    def has_delete_permission(self, request, obj=None):
        return False
