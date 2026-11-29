"""Самостоятельные заявки сотрудников и подтверждённые аккаунты, созданные администратором."""
from django import forms
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import UserCreationForm
from django.contrib.auth.models import Group, Permission, User
from django.core.exceptions import PermissionDenied
from django.db import IntegrityError, transaction
from django.db.models import Q
from django.core.paginator import Paginator
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from .models import AdminFactor, Department, Enrollment, Event, SecurityProfile
from .locking import archive_transaction
from .factor import reauthenticate
from .views import page


class SignupForm(UserCreationForm):
    first_name = forms.CharField(label="Имя", max_length=150)
    last_name = forms.CharField(label="Фамилия", max_length=150)
    requested_department = forms.CharField(label="Название подразделения", max_length=120)

    def clean_username(self):
        name = super().clean_username()
        if name.casefold() in {"employee", "archivist", "administrator", "admin", "root"}:
            raise forms.ValidationError("Выберите личное имя пользователя.")
        return name

    class Meta:
        model = User
        fields = ["username", "first_name", "last_name", "requested_department"]


class AdminCreateUserForm(UserCreationForm):
    """Белый список полей: флаги суперпользователя нельзя подставить скрытым параметром."""
    first_name = forms.CharField(label="Имя", max_length=150)
    last_name = forms.CharField(label="Фамилия", max_length=150)
    email = forms.EmailField(label="Рабочая почта", required=False)
    role = forms.ChoiceField(label="Роль", initial="employee", choices=[
        ("employee", "Сотрудник"), ("archivist", "Архивариус"), ("administrator", "Администратор")])
    department = forms.ModelChoiceField(label="Подразделение", queryset=Department.objects.order_by("name"),
                                        required=False, empty_label="Только общий архив")
    clearances = forms.MultipleChoiceField(label="Допуски к закрытым материалам", required=False,
        widget=forms.CheckboxSelectMultiple, choices=[
            ("read_official", "Для служебного пользования"),
            ("read_confidential", "Конфиденциально"),
            ("read_trade_secret", "Коммерческая тайна")])

    class Meta:
        model = User
        fields = ["username", "first_name", "last_name", "email"]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["password1"].label = "Начальный пароль пользователя"
        self.fields["password2"].label = "Повторите начальный пароль"
        self.fields["role"].help_text = "Администратор получает все права на файлы, пользователей и настройки защиты."
        self.fields["clearances"].help_text = "Допуски независимы. Сотруднику также нужно одобрение на скачивание версии. Права группы архивариусов суммируются с личными."

    def clean(self):
        values = super().clean()
        inherited = values.get("role") == "archivist" and Group.objects.filter(name="Архивариусы",
            permissions__content_type__app_label="registry", permissions__codename__in=[
                "read_official", "read_confidential", "read_trade_secret"]).exists()
        if (values.get("role") != "administrator" and (values.get("clearances") or inherited)
                and not values.get("department")):
            self.add_error("department", "Для закрытых материалов укажите подразделение пользователя.")
        return values


def signup(request):
    if request.user.is_authenticated:
        return redirect("catalog")
    form = SignupForm(request.POST if request.method == "POST" else None)
    if form.is_valid():
        try:
            with transaction.atomic():
                account = form.save(commit=False)
                account.is_active = False
                account.save()
                Enrollment.objects.create(user=account, requested_department=form.cleaned_data["requested_department"])
        except IntegrityError:
            form.add_error("username", "Выберите другое имя пользователя.")
        else:
            messages.success(request, "Заявка принята. После подтверждения администратором вы сможете войти.")
            return redirect("login")
    return render(request, "signup.html", {"form": form})


@login_required
def enrollments(request):
    if not request.user.is_superuser:
        raise PermissionDenied
    query = request.GET.get("q", "").strip()[:120]
    rows = Enrollment.objects.select_related("user", "reviewed_by")
    if query:
        rows = rows.filter(Q(user__username__icontains=query) | Q(user__first_name__icontains=query) |
                           Q(user__last_name__icontains=query) | Q(user__email__icontains=query))
    return page(request, "enrollments.html", query=query,
                pending=Paginator(rows.filter(state="pending").order_by("created"), 10).get_page(request.GET.get("pending_page")),
                history=Paginator(rows.exclude(state="pending").order_by("-reviewed_at", "-pk"), 25).get_page(request.GET.get("history_page")),
                departments=Department.objects.order_by("name"),
                pending_count=Enrollment.objects.filter(state="pending").count(),
                active_count=User.objects.filter(is_active=True).count(),
                admin_created_count=Enrollment.objects.filter(source="admin").count())


@login_required
@archive_transaction
def create_user(request):
    if not request.user.is_superuser:
        raise PermissionDenied
    form = AdminCreateUserForm(request.POST if request.method == "POST" else None)
    if request.method == "POST" and form.is_valid() and reauthenticate(request):
        try:
            # Все связи и права создаются вместе: при ошибке не останется частичного аккаунта.
            with transaction.atomic():
                account = form.save(commit=False)
                role = form.cleaned_data["role"]
                account.is_active = True
                account.is_staff = account.is_superuser = role == "administrator"
                account.save()
                department = form.cleaned_data["department"]
                if department:
                    department.members.add(account)
                if role == "archivist":
                    group, _ = Group.objects.get_or_create(name="Архивариусы")
                    account.groups.add(group)
                if role != "administrator":
                    permissions = Permission.objects.filter(content_type__app_label="registry",
                        content_type__model="document", codename__in=form.cleaned_data["clearances"])
                    account.user_permissions.set(permissions)
                SecurityProfile.objects.create(user=account, must_change_password=True)
                Enrollment.objects.create(user=account, source="admin", state="approved",
                    requested_department=department.name if department else "Общий архив",
                    reviewed_by=request.user, reviewed_at=timezone.now())
                role_label = dict(form.fields["role"].choices)[role]
                Event.objects.create(actor=request.user, action=f"Создан пользователь #{account.pk}: {role_label}")
                # Личные допуски не подменяют унаследованные права группы архивариусов.
                rights = "все права" if account.is_superuser else ", ".join(form.cleaned_data["clearances"]) or "не назначены"
                Event.objects.create(actor=request.user, action=f"Личные допуски пользователя #{account.pk}: {rights}"[:160])
                Event.objects.create(actor=request.user, action=f"Подразделение пользователя #{account.pk}: {department.pk if department else 'общий архив'}")
        except IntegrityError:
            form.add_error("username", "Аккаунт не создан. Проверьте, не занято ли это имя пользователя.")
        else:
            messages.success(request, f"Пользователь {account.username} создан. Передайте начальный пароль лично или по согласованному защищённому каналу. При входе потребуется смена пароля.")
            return redirect("enrollments")
    return page(request, "user_create.html", form=form,
                factor=AdminFactor.objects.filter(user=request.user, confirmed=True).first())


@login_required
@require_POST
@transaction.atomic
def review(request, pk):
    if not request.user.is_superuser:
        raise PermissionDenied
    entry = get_object_or_404(Enrollment.objects.select_for_update(), pk=pk, state="pending")
    decision = request.POST.get("decision")
    if decision not in ("approved", "denied"):
        raise PermissionDenied
    if decision == "approved":
        dept_id = request.POST.get("department")
        if dept_id:
            get_object_or_404(Department, pk=dept_id).members.add(entry.user)
        entry.user.is_active = True
        entry.user.save(update_fields=["is_active"])
    entry.state = decision
    entry.reviewed_by = request.user
    entry.reviewed_at = timezone.now()
    entry.save()
    Event.objects.create(actor=request.user, action=f"Регистрация {entry.user.username}: {entry.get_state_display()}"[:160])
    messages.success(request, f"Регистрация {entry.user.username}: {entry.get_state_display()}.")
    return redirect("enrollments")
