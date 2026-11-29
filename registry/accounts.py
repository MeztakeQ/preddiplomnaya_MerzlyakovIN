"""Смена начального/личного пароля без доступа к документам до её завершения."""
from django.contrib import messages
from django.contrib.auth import update_session_auth_hash
from django.contrib.auth.decorators import login_required
from django.contrib.auth.forms import PasswordChangeForm
from django.http import HttpResponse
from django.shortcuts import redirect
from .factor import clear_limit, consume_code
from .locking import archive_transaction
from .middleware import over_limit
from .models import AdminFactor, Event, SecurityProfile
from .sessions import revoke_others
from .views import page


@login_required
@archive_transaction
def change_password(request):
    profile, _ = SecurityProfile.objects.get_or_create(user=request.user)
    item = AdminFactor.objects.filter(user=request.user, confirmed=True).first()
    form = PasswordChangeForm(request.user, request.POST if request.method == 'POST' else None)
    if request.method == 'POST':
        if over_limit(f'password-change:{request.user.pk}', 8):
            return HttpResponse('Слишком много попыток. Повторите через 15 минут.', status=429,
                                headers={'Retry-After': '900'})
        valid = form.is_valid()
        if valid and form.cleaned_data['old_password'] == form.cleaned_data['new_password1']:
            form.add_error('new_password1', 'Новый пароль должен отличаться от начального/текущего.')
            valid = False
        if valid and item and not consume_code(item, request.POST.get('code', '')):
            form.add_error(None, 'Введите новый код 2FA или неиспользованный резервный код.')
            valid = False
        if valid:
            form.save()
            update_session_auth_hash(request, request.user)
            profile.must_change_password = False
            profile.save(update_fields=['must_change_password'])
            revoke_others(request)
            clear_limit(f'password-change:{request.user.pk}')
            Event.objects.create(actor=request.user, action='Пользователь изменил пароль')
            messages.success(request, 'Пароль изменён. Остальные сеансы завершены.')
            return redirect('account_security')
        Event.objects.create(actor=request.user, action='Отклонена смена пароля')
    return page(request, 'password_change.html', form=form, mandatory=profile.must_change_password, factor=item)
