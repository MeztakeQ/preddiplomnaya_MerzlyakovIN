"""Создание сотрудника, назначение прав и обязательная смена начального пароля."""
from unittest.mock import patch

import pyotp
from django.contrib.auth.models import Group, Permission, User
from django.db import IntegrityError
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from .models import AdminFactor, Department, Enrollment, Event, SecurityPolicy, SecurityProfile


# Быстрый хешер действует только в этом классе; правила сложности проверяет реальная форма.
@override_settings(REQUIRE_ADMIN_FACTOR=False,
                   PASSWORD_HASHERS=['django.contrib.auth.hashers.MD5PasswordHasher'])
class AdminAccountTests(TestCase):
    def setUp(self):
        self.password = 'Owner-initial!92xq'
        self.initial = 'Employee-first!57mp'
        self.replacement = 'Personal-changed!83vz'
        self.admin = User.objects.create_superuser('account.owner', password=self.password)
        self.department = Department.objects.create(name='Проектный отдел')
        self.client = Client(HTTP_HOST='localhost')
        self.client.force_login(self.admin)

    def fields(self, **changes):
        values = {'username': 'new.employee', 'first_name': 'Анна', 'last_name': 'Соколова',
                  'email': 'anna@example.test', 'password1': self.initial, 'password2': self.initial,
                  'role': 'employee', 'department': str(self.department.pk),
                  'clearances': ['read_official'], 'password': self.password}
        values.update(changes)
        return values

    def create(self, **changes):
        return self.client.post(reverse('create_user'), self.fields(**changes))

    def login_employee(self):
        response = self.create()
        self.assertEqual(response.status_code, 302)
        user = User.objects.get(username='new.employee')
        client = Client(HTTP_HOST='localhost')
        self.assertTrue(client.login(username=user.username, password=self.initial))
        return user, client

    def password_fields(self, **changes):
        values = {'old_password': self.initial, 'new_password1': self.replacement,
                  'new_password2': self.replacement}
        values.update(changes)
        return values

    def enable_factor(self, user, client, password):
        client.post(reverse('factor_begin'), {'password': password})
        secret = client.get(reverse('account_security')).context['secret']
        response = client.post(reverse('factor_confirm'), {'code': pyotp.TOTP(secret).now()})
        self.assertEqual(response.status_code, 200)
        return response.context['recovery_codes']

    def test_creation_and_history_are_superuser_only(self):
        self.assertContains(self.client.get(reverse('enrollments')), 'Добавить пользователя')
        self.assertEqual(self.client.get(reverse('create_user')).status_code, 200)
        for staff in (False, True):
            user = User.objects.create_user('staff' if staff else 'reader', is_staff=staff)
            if staff:
                user.groups.add(Group.objects.create(name='Архивариусы'))
            self.client.force_login(user)
            self.assertEqual(self.client.get(reverse('enrollments')).status_code, 403)
            self.assertEqual(self.client.get(reverse('create_user')).status_code, 403)
            self.assertEqual(self.create().status_code, 403)
        self.assertFalse(User.objects.filter(username='new.employee').exists())
        self.client.logout()
        self.assertEqual(self.client.get(reverse('create_user')).status_code, 302)

    def test_employee_permissions_department_and_secret_free_audit(self):
        response = self.create(is_superuser='on', is_staff='on', groups=['1'], user_permissions=['1'])
        self.assertRedirects(response, reverse('enrollments'))
        user = User.objects.get(username='new.employee')
        self.assertTrue(user.is_active)
        self.assertFalse(user.is_superuser or user.is_staff)
        self.assertTrue(user.check_password(self.initial))
        self.assertNotEqual(user.password, self.initial)
        self.assertTrue(self.department.members.filter(pk=user.pk).exists())
        self.assertTrue(user.has_perm('registry.read_official'))
        self.assertFalse(user.has_perm('registry.read_confidential'))
        self.assertFalse(user.has_perm('registry.read_trade_secret'))
        self.assertFalse(user.groups.exists())
        self.assertTrue(SecurityProfile.objects.get(user=user).must_change_password)
        entry = Enrollment.objects.get(user=user)
        self.assertEqual((entry.state, entry.source, entry.reviewed_by), ('approved', 'admin', self.admin))
        self.assertIsNotNone(entry.reviewed_at)
        actions = '\n'.join(Event.objects.values_list('action', flat=True))
        self.assertIn('Создан пользователь', actions)
        self.assertIn('read_official', actions)
        self.assertNotIn(self.initial, actions)
        self.assertNotIn(self.password, actions)
        history = self.client.get(reverse('enrollments'))
        self.assertContains(history, 'Создан администратором')
        self.assertEqual(history.context['admin_created_count'], 1)

    def test_archivist_and_administrator_roles_are_explicit(self):
        self.assertEqual(self.create(role='archivist').status_code, 302)
        user = User.objects.get(username='new.employee')
        self.assertTrue(user.groups.filter(name='Архивариусы').exists())
        self.assertFalse(user.is_staff or user.is_superuser)
        self.assertEqual(self.create(username='new.owner', role='administrator', department='', clearances=[]).status_code, 302)
        admin = User.objects.get(username='new.owner')
        self.assertTrue(admin.is_staff and admin.is_superuser)
        self.assertTrue(admin.has_perm('registry.read_trade_secret'))
        self.assertTrue(SecurityProfile.objects.get(user=admin).must_change_password)

    def test_restricted_clearance_needs_department_including_inherited_rights(self):
        response = self.create(department='')
        self.assertIn('department', response.context['form'].errors)
        group = Group.objects.create(name='Архивариусы')
        group.permissions.add(Permission.objects.get(content_type__app_label='registry', codename='read_confidential'))
        response = self.create(role='archivist', clearances=[], department='')
        self.assertIn('department', response.context['form'].errors)
        self.assertFalse(User.objects.filter(username='new.employee').exists())
        self.assertEqual(self.create(clearances=[], department='').status_code, 302)

    def test_invalid_inputs_never_create_partial_account(self):
        cases = [({'role': 'root'}, 'role'), ({'clearances': ['change_user']}, 'clearances'),
                 ({'email': 'invalid'}, 'email'), ({'password2': 'does-not-match'}, 'password2'),
                 ({'password1': '123456', 'password2': '123456'}, 'password2'),
                 ({'department': '99999'}, 'department')]
        for changes, field in cases:
            with self.subTest(field=field, changes=changes):
                response = self.create(**changes)
                self.assertEqual(response.status_code, 200)
                self.assertIn(field, response.context['form'].errors)
                self.assertFalse(User.objects.filter(username='new.employee').exists())
        self.assertFalse(Enrollment.objects.exists())

    def test_duplicate_username_is_rejected_case_insensitively(self):
        User.objects.create_user('New.Employee')
        response = self.create()
        self.assertIn('username', response.context['form'].errors)
        self.assertFalse(Enrollment.objects.exists())

    def test_creation_rolls_back_all_related_rows(self):
        with patch('registry.enrollment.Enrollment.objects.create', side_effect=IntegrityError('test collision')):
            response = self.create()
        self.assertEqual(response.status_code, 200)
        self.assertFalse(User.objects.filter(username='new.employee').exists())
        self.assertFalse(self.department.members.exists())
        self.assertFalse(Event.objects.filter(action__startswith='Создан пользователь').exists())

    def test_wrong_admin_password_and_csrf_block_creation(self):
        self.assertEqual(self.create(password='incorrect').status_code, 200)
        self.assertFalse(User.objects.filter(username='new.employee').exists())
        strict = Client(enforce_csrf_checks=True, HTTP_HOST='localhost')
        strict.force_login(self.admin)
        self.assertEqual(strict.post(reverse('create_user'), self.fields()).status_code, 403)
        self.assertFalse(User.objects.filter(username='new.employee').exists())

    def test_admin_mfa_requires_fresh_code_for_creation(self):
        codes = self.enable_factor(self.admin, self.client, self.password)
        self.assertEqual(self.create().status_code, 200)
        self.assertFalse(User.objects.filter(username='new.employee').exists())
        self.assertEqual(self.create(code=codes[0]).status_code, 302)
        self.assertEqual(self.create(username='another.employee', code=codes[0]).status_code, 200)
        self.assertFalse(User.objects.filter(username='another.employee').exists())
        self.client.logout()
        self.client.force_login(self.admin)
        self.assertRedirects(self.client.get(reverse('create_user')), reverse('verify_factor'))

    def test_first_login_blocks_all_data_and_admin_routes(self):
        user, client = self.login_employee()
        for path in ['/', '/admin/', '/team/registrations/', reverse('download', args=[999]), '/account/security/']:
            self.assertRedirects(client.get(path), reverse('change_password'))
        self.assertRedirects(client.post(reverse('create_user'), self.fields()), reverse('change_password'))
        page = client.get(reverse('change_password'))
        self.assertContains(page, 'Задайте свой пароль')
        self.assertNotContains(page, self.initial)

    def test_initial_password_change_validates_and_revokes_other_sessions(self):
        user, client = self.login_employee()
        other = Client(HTTP_HOST='localhost')
        other.force_login(user)
        other.get(reverse('change_password'))
        wrong_cases = [{'old_password': 'wrong'}, {'new_password2': 'different'},
                       {'new_password1': '123', 'new_password2': '123'},
                       {'new_password1': self.initial, 'new_password2': self.initial}]
        for changes in wrong_cases:
            response = client.post(reverse('change_password'), self.password_fields(**changes))
            self.assertEqual(response.status_code, 200)
            self.assertTrue(response.context['form'].errors)
            self.assertTrue(SecurityProfile.objects.get(user=user).must_change_password)
        response = client.post(reverse('change_password'), self.password_fields())
        self.assertRedirects(response, reverse('account_security'))
        self.assertFalse(SecurityProfile.objects.get(user=user).must_change_password)
        user.refresh_from_db()
        self.assertTrue(user.check_password(self.replacement))
        self.assertFalse(user.check_password(self.initial))
        self.assertEqual(client.get('/').status_code, 200)
        self.assertEqual(other.get('/').status_code, 302)
        self.assertFalse(Client().login(username=user.username, password=self.initial))
        self.assertTrue(Event.objects.filter(actor=user, action='Пользователь изменил пароль').exists())

    def test_new_admin_must_change_password_before_django_admin(self):
        self.create(role='administrator')
        user = User.objects.get(username='new.employee')
        other = Client(HTTP_HOST='localhost'); other.force_login(user)
        self.assertRedirects(other.get('/admin/'), reverse('change_password'))
        other.post(reverse('change_password'), self.password_fields())
        self.assertEqual(other.get('/admin/').status_code, 200)

    def test_mandatory_mfa_enrollment_follows_password_change_without_loop(self):
        user, client = self.login_employee()
        SecurityPolicy.objects.create(pk=1, mfa_scope='all')
        self.assertRedirects(client.get('/'), reverse('change_password'))
        response = client.post(reverse('change_password'), self.password_fields(), follow=True)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.resolver_match.url_name, 'account_security')
        self.assertRedirects(client.get('/'), reverse('account_security'))
        self.enable_factor(user, client, self.replacement)
        self.assertEqual(client.get('/').status_code, 200)

    def test_enabled_factor_protects_password_change_and_cannot_be_skipped(self):
        user, client = self.login_employee()
        client.post(reverse('change_password'), self.password_fields())
        codes = self.enable_factor(user, client, self.replacement)
        SecurityProfile.objects.filter(user=user).update(must_change_password=True)
        user.refresh_from_db()
        client.logout(); client.force_login(user)
        self.assertRedirects(client.get(reverse('change_password')), reverse('verify_factor'))
        client.post(reverse('verify_factor'), {'code': codes[0]})
        self.assertRedirects(client.get('/'), reverse('change_password'))
        values = {'old_password': self.replacement, 'new_password1': 'Another-personal!21kz',
                  'new_password2': 'Another-personal!21kz'}
        response = client.post(reverse('change_password'), values)
        self.assertTrue(response.context['form'].non_field_errors())
        self.assertTrue(SecurityProfile.objects.get(user=user).must_change_password)
        values['code'] = codes[1]
        self.assertRedirects(client.post(reverse('change_password'), values), reverse('account_security'))
        self.assertFalse(SecurityProfile.objects.get(user=user).must_change_password)

    def test_password_change_has_csrf_and_rate_limit(self):
        user, client = self.login_employee()
        strict = Client(enforce_csrf_checks=True, HTTP_HOST='localhost'); strict.force_login(user)
        self.assertEqual(strict.post(reverse('change_password'), self.password_fields()).status_code, 403)
        for _ in range(8):
            self.assertEqual(client.post(reverse('change_password'), self.password_fields(old_password='wrong')).status_code, 200)
        self.assertEqual(client.post(reverse('change_password'), self.password_fields()).status_code, 429)
        self.assertTrue(SecurityProfile.objects.get(user=user).must_change_password)

    def test_history_search_and_pagination_keep_review_queue_separate(self):
        for i in range(27):
            user = User.objects.create_user(f'history.{i}', first_name='Архивный', email=f'user{i}@example.test')
            Enrollment.objects.create(user=user, source='admin', state='approved', reviewed_by=self.admin,
                                      reviewed_at=timezone.now(), requested_department='Общий архив')
        applicant = User.objects.create_user('waiting.applicant', is_active=False)
        Enrollment.objects.create(user=applicant, requested_department='Проектный отдел')
        response = self.client.get(reverse('enrollments'))
        self.assertEqual(response.context['pending_count'], 1)
        self.assertEqual(len(response.context['pending']), 1)
        self.assertEqual(len(response.context['history']), 25)
        response = self.client.get(reverse('enrollments'), {'history_page': 2})
        self.assertEqual(len(response.context['history']), 2)
        response = self.client.get(reverse('enrollments'), {'q': 'user12@example.test'})
        self.assertEqual(response.context['history'].paginator.count, 1)
        self.assertEqual(response.context['history'][0].user.username, 'history.12')
        self.assertEqual(response.context['pending'].paginator.count, 0)
