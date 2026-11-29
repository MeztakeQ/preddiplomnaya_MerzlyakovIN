"""Формы ввода: проверка PDF и допустимых грифов выполняется на сервере."""
from django import forms
from django.core.exceptions import ValidationError
from .models import Department, Document


class UploadForm(forms.Form):
    file = forms.FileField(label="Файл PDF (до 5 МБ)")

    def clean_file(self):
        upload = self.cleaned_data["file"]
        if upload.size > 5 * 1024 * 1024 or not upload.name.lower().endswith(".pdf"):
            raise ValidationError("Выберите PDF размером до 5 МБ.")
        data = upload.read()
        if not data.startswith(b"%PDF-") or b"%%EOF" not in data[-1024:]:
            raise ValidationError("Файл не содержит ожидаемых признаков PDF.")
        from io import BytesIO
        from pypdf import PdfReader
        from pypdf.errors import PdfReadError
        try:
            reader = PdfReader(BytesIO(data), strict=True)
            if reader.is_encrypted or not reader.pages:
                raise ValidationError("Нужен читаемый PDF без пароля, содержащий хотя бы одну страницу.")
            root = reader.root_object
            names = root.get("/Names", {})
            if hasattr(names, "get_object"):
                names = names.get_object()
            if any(key in root for key in ("/OpenAction", "/AA")) or any(
                key in names for key in ("/JavaScript", "/EmbeddedFiles")
            ):
                raise ValidationError("PDF с автоматическими действиями или вложениями не принимается.")
        except (PdfReadError, ValueError, KeyError, TypeError, RecursionError) as exc:
            raise ValidationError("Структура PDF повреждена.") from exc
        return data


class RegistrationForm(UploadForm, forms.ModelForm):
    def __init__(self, *args, user, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["department"].queryset = Department.objects.all() if user.is_superuser else user.archive_departments.all()
        self.fields["level"].choices = [(code, label) for code, label in Document.Level.choices
            if code == "internal" or user.has_perm({"confidential": "registry.read_confidential",
                "official": "registry.read_official", "secret": "registry.read_trade_secret"}[code])]
        self.fields["department"].empty_label = "Общий архив — видно всем сотрудникам"
        self.fields["level"].help_text = "ДСП, конфиденциальные материалы и коммерческая тайна требуют отдельного допуска и подразделения."
        self.fields["number"].help_text = "Уникальный номер в текущем состоянии архива."

    def clean_number(self):
        number = self.cleaned_data["number"].strip()
        if Document.objects.filter(number=number, is_active=True).exists():
            raise ValidationError("Документ с этим номером уже есть в текущем архиве.")
        return number

    def clean(self):
        data = super().clean()
        if data.get("level") in ("official", "confidential", "secret") and not data.get("department"):
            self.add_error("department", "Для этого грифа выберите подразделение-владельца.")
        return data

    class Meta:
        model = Document
        fields = ["number", "title", "kind", "department", "level"]
