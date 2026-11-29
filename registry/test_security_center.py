"""Проверки 2FA, отзывов сеансов, политики защиты и локального HTTPS."""
import json
from datetime import timedelta
from hashlib import sha256
from pathlib import Path
from io import StringIO
from tempfile import TemporaryDirectory
from uuid import uuid4
import pyotp
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from django.core.management import call_command
from django.core.management.base import CommandError
from django.contrib.auth.models import User
from django.contrib.sessions.models import Session
from django.test import Client, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone
from . import backups, factor, local_tls
from .models import (AdminFactor, RecoveryCode, SecurityPolicy, SecurityProfile, SecurityScan,
                     UserSession, Event, ArchiveState)
from .test_workspace import seed


@override_settings(REQUIRE_ADMIN_FACTOR=False)
class AccountSecurityTests(TestCase):
    def setUp(self):
        self.password = 'Account-security-test!5628'
        self.user = User.objects.create_user('employee.2fa', password=self.password)
        self.admin = User.objects.create_superuser('security.owner', password=self.password)
        self.client = Client(HTTP_HOST='localhost')
        self.client.force_login(self.user)

    def enable(self, user=None, client=None):
        user = user or self.user
        client = client or self.client
        client.force_login(user)
        result = client.post(reverse('factor_begin'), {'password': self.password})
        self.assertEqual(result.status_code, 302)
        page = client.get(reverse('account_security'))
        secret = page.context['secret']
        self.assertTrue(secret)
        item = AdminFactor.objects.get(user=user)
        self.assertNotIn(secret.encode(), bytes(item.secret))
        response = client.post(reverse('factor_confirm'), {'code': pyotp.TOTP(secret).now()})
        self.assertEqual(response.status_code, 200)
        codes = response.context['recovery_codes']
        self.assertEqual(len(codes), 8)
        item.refresh_from_db()
        return item, secret, codes

    def test_setup_requires_password_and_get_does_not_create_secret(self):
        response = self.client.get(reverse('account_security'))
        self.assertEqual(response.status_code, 200)
        self.assertFalse(AdminFactor.objects.exists())
        self.client.post(reverse('factor_begin'), {'password': 'wrong'})
        self.assertFalse(AdminFactor.objects.exists())
        self.assertEqual(self.client.get(reverse('factor_begin')).status_code, 405)
        self.assertEqual(self.client.get(reverse('factor_qr')).status_code, 404)

    def test_qr_secret_expiry_and_single_display_codes(self):
        self.client.post(reverse('factor_begin'), {'password': self.password})
        qr = self.client.get(reverse('factor_qr'))
        self.assertEqual(qr.status_code, 200)
        self.assertIn(b'<svg', qr.content)
        self.assertIn('no-store', qr['Cache-Control'])
        item = AdminFactor.objects.get(user=self.user)
        other = Client(HTTP_HOST='localhost'); other.force_login(self.user)
        self.assertFalse(other.get(reverse('account_security')).context['secret'])
        self.assertEqual(other.get(reverse('factor_qr')).status_code, 404)
        self.assertFalse(self.client.get(reverse('account_security'), REMOTE_ADDR='192.0.2.2').context['secret'])
        self.assertEqual(self.client.post(reverse('factor_confirm'), {'code': '123456'}, REMOTE_ADDR='192.0.2.2').status_code, 403)
        item.started = timezone.now()-timedelta(minutes=11); item.save()
        self.assertEqual(self.client.get(reverse('factor_qr')).status_code, 404)
        self.client.post(reverse('factor_confirm'), {'code': pyotp.TOTP(factor.secret_for(item)).now()})
        item.refresh_from_db(); self.assertFalse(item.confirmed)
        item, secret, codes = self.enable()
        self.assertEqual(RecoveryCode.objects.filter(factor=item).count(), 8)
        self.assertTrue(all(len(d) == 64 for d in item.recovery_codes.values_list('digest', flat=True)))
        page = self.client.get(reverse('account_security'))
        self.assertFalse(page.context['secret'])
        self.assertNotContains(page, codes[0])
        self.assertEqual(self.client.get(reverse('factor_qr')).status_code, 404)

    def test_optional_user_cannot_bypass_factor_and_codes_are_single_use(self):
        item, secret, codes = self.enable()
        self.client.logout(); self.client.force_login(self.user)
        self.assertRedirects(self.client.get('/'), reverse('verify_factor'))
        self.assertRedirects(self.client.get(reverse('factor_disable')), reverse('verify_factor'))
        session = self.client.session; session['verified_admin'] = self.user.pk; session.save()
        self.assertRedirects(self.client.get('/'), reverse('verify_factor'))
        reused = pyotp.TOTP(secret).generate_otp(item.last_step)
        self.assertEqual(self.client.post(reverse('verify_factor'), {'code': reused}).status_code, 200)
        self.assertEqual(self.client.post(reverse('verify_factor'), {'code': codes[0]}).status_code, 302)
        self.assertEqual(self.client.get('/').status_code, 200)
        self.client.logout(); self.client.force_login(self.user)
        self.client.post(reverse('verify_factor'), {'code': codes[0]})
        self.assertRedirects(self.client.get('/'), reverse('verify_factor'))
        self.assertEqual(item.recovery_codes.filter(used_at__isnull=False).count(), 1)

    def test_wrong_code_limit_even_when_password_correct(self):
        self.enable()
        self.client.logout(); self.client.force_login(self.user)
        for _ in range(8):
            self.client.post(reverse('verify_factor'), {'code': 'not-a-code'})
        item = AdminFactor.objects.get(user=self.user)
        valid = pyotp.TOTP(factor.secret_for(item)).generate_otp(item.last_step+1)
        self.client.post(reverse('verify_factor'), {'code': valid})
        self.assertRedirects(self.client.get('/'), reverse('verify_factor'))

    def test_regeneration_revokes_codes_and_other_sessions(self):
        item, secret, codes = self.enable()
        other = Client(HTTP_HOST='localhost'); other.force_login(self.user)
        other.post(reverse('verify_factor'), {'code': codes[0]})
        response = self.client.post(reverse('factor_codes'), {'password': self.password, 'code': codes[1]})
        self.assertEqual(response.status_code, 200)
        self.assertNotEqual(codes, response.context['recovery_codes'])
        self.assertRedirects(other.get('/'), reverse('login') + '?next=/')
        self.assertFalse(RecoveryCode.objects.filter(digest=sha256(codes[2].replace('-', '').encode()).hexdigest()).exists())
        self.assertEqual(self.client.get('/').status_code, 200)

    def test_disable_requires_reauthentication_and_obeys_policy(self):
        item, secret, codes = self.enable()
        self.client.post(reverse('factor_disable'), {'password': 'wrong', 'code': codes[0]})
        self.assertTrue(AdminFactor.objects.get(pk=item.pk).confirmed)
        SecurityPolicy.objects.create(pk=1, mfa_scope='all')
        self.client.post(reverse('factor_disable'), {'password': self.password, 'code': codes[0]})
        self.assertTrue(AdminFactor.objects.filter(pk=item.pk).exists())
        SecurityPolicy.objects.filter(pk=1).update(mfa_scope='optional')
        self.client.post(reverse('factor_disable'), {'password': self.password, 'code': codes[0]})
        self.assertFalse(AdminFactor.objects.filter(pk=item.pk).exists())
        self.assertFalse(RecoveryCode.objects.exists())

    def test_policy_requires_own_factor_and_cannot_weaken_environment(self):
        self.client.force_login(self.admin)
        self.client.post(reverse('security_policy'), {'scope': 'all', 'password': self.password})
        self.assertFalse(SecurityPolicy.objects.exists())
        item, secret, codes = self.enable(self.admin)
        self.client.post(reverse('security_policy'), {'scope': 'all', 'password': self.password, 'code': codes[0]})
        self.assertEqual(SecurityPolicy.objects.get(pk=1).mfa_scope, 'all')
        other = Client(HTTP_HOST='localhost'); other.force_login(self.user)
        self.assertRedirects(other.get('/'), reverse('account_security'))
        with override_settings(REQUIRE_ADMIN_FACTOR=True):
            self.client.post(reverse('security_policy'), {'scope': 'optional', 'password': self.password, 'code': codes[1]})
            self.assertEqual(SecurityPolicy.objects.get(pk=1).mfa_scope, 'all')

    def test_session_revocation_uses_opaque_id_and_enforces_owner(self):
        first = self.client; first.get('/')
        second = Client(HTTP_HOST='localhost'); second.force_login(self.user); second.get('/')
        third = Client(HTTP_HOST='localhost'); third.force_login(self.admin); third.get('/')
        item = UserSession.objects.get(session_id=second.session.session_key)
        admin_item = UserSession.objects.get(session_id=third.session.session_key)
        response = first.get(reverse('account_security'))
        self.assertNotContains(response, second.session.session_key)
        self.assertEqual(first.post(reverse('close_session', args=[admin_item.pk]), {'password': self.password}).status_code, 404)
        first.post(reverse('close_session', args=[item.pk]), {'password': self.password})
        self.assertFalse(Session.objects.filter(session_key=item.session_id).exists())
        self.assertEqual(first.get('/').status_code, 200)
        self.assertEqual(second.get('/').status_code, 302)
        self.assertEqual(third.get('/').status_code, 200)

    def test_close_others_revokes_untracked_session_epoch(self):
        other = Client(HTTP_HOST='localhost'); other.force_login(self.user)
        self.assertFalse(UserSession.objects.filter(session_id=other.session.session_key).exists())
        self.client.post(reverse('close_other_sessions'), {'password': self.password})
        self.assertRedirects(other.get('/'), reverse('login'))
        self.assertEqual(self.client.get('/').status_code, 200)

    def test_csrf_and_remote_http_setup(self):
        client = Client(enforce_csrf_checks=True, HTTP_HOST='localhost'); client.force_login(self.user)
        self.assertEqual(client.post(reverse('factor_begin'), {'password': self.password}).status_code, 403)
        response = self.client.post(reverse('factor_begin'), {'password': self.password}, REMOTE_ADDR='192.0.2.5')
        self.assertEqual(response.status_code, 302)
        self.assertFalse(AdminFactor.objects.exists())

    def test_security_report_and_admin_only_endpoints(self):
        self.assertEqual(self.client.get(reverse('security_center')).status_code, 403)
        for name in ('security_scan', 'security_policy', 'https_prepare'):
            self.assertEqual(self.client.post(reverse(name), {}).status_code, 403)
        self.client.force_login(self.admin)
        self.assertEqual(self.client.get(reverse('security_center')).status_code, 200)
        self.client.post(reverse('security_scan'))
        scan = SecurityScan.objects.get()
        self.assertEqual(next(row for row in scan.checks if row['key']=='transport')['status'], 'attention')
        result = self.client.get(reverse('security_report', args=[scan.pk]))
        self.assertEqual(result.status_code, 200)
        self.assertNotIn('secret', result.content.decode().lower())
        self.client.force_login(self.user)
        self.assertEqual(self.client.get(reverse('security_report', args=[scan.pk])).status_code, 403)

    def test_https_setup_and_public_certificate(self):
        self.client.force_login(self.admin)
        with TemporaryDirectory() as directory, override_settings(
            LOCAL_TLS_DIR=Path(directory)/'tls', LOCAL_TLS_CONFIG=Path(directory)/'local-https.json', ALLOW_LOCAL_TLS_SETUP=True):
            url = reverse('https_prepare')
            self.assertEqual(self.client.get(url).status_code, 405)
            self.client.post(url, {'password': 'wrong', 'port': 8443})
            self.assertFalse(Path(directory, 'local-https.json').exists())
            self.assertEqual(self.client.post(url, {'password': self.password, 'port': 8443}, REMOTE_ADDR='192.0.2.2').status_code, 403)
            self.client.post(url, {'password': self.password, 'port': 8443})
            self.assertEqual(json.loads(Path(directory, 'local-https.json').read_text()), {'enabled': True, 'port': 8443})
            info = local_tls.certificate_info()
            self.assertTrue(info['valid']); self.assertGreaterEqual(info['days'], 89)
            self.assertTrue(Path(directory, 'tls/localhost.cer').exists())
            public = self.client.get(reverse('https_certificate'))
            certificate = x509.load_der_x509_certificate(public.content)
            self.assertEqual(sha256(public.content).hexdigest().upper(), info['fingerprint'])
            self.assertNotIn(b'PRIVATE KEY', public.content)
            self.assertEqual(certificate.subject, certificate.issuer)
            before = local_tls.paths()[1].read_bytes()
            self.client.post(url, {'password': self.password, 'port': 9443})
            self.assertEqual(local_tls.paths()[1].read_bytes(), before)
            self.client.post(url, {'password': self.password, 'port': -1})
            self.assertEqual(local_tls.certificate_info()['port'], 9443)
            self.assertContains(self.client.get(reverse('security_center')), 'Следующий запуск')

    def test_factor_generation_invalidates_previous_verification(self):
        item, _, _ = self.enable()
        AdminFactor.objects.filter(pk=item.pk).update(generation=uuid4())
        self.assertRedirects(self.client.get('/'), reverse('verify_factor'))

    def test_emergency_reset_requires_explicit_user_and_revokes_sessions(self):
        item, _, _ = self.enable()
        with self.assertRaises(CommandError):
            call_command('reset_two_factor', self.user.username, confirm_user='someone.else', stdout=StringIO())
        self.assertTrue(AdminFactor.objects.filter(pk=item.pk).exists())
        call_command('reset_two_factor', self.user.username, confirm_user=self.user.username, stdout=StringIO())
        self.assertFalse(AdminFactor.objects.filter(pk=item.pk).exists())
        self.user.refresh_from_db(); self.assertTrue(self.user.check_password(self.password))
        self.assertEqual(self.client.get('/').status_code, 302)
        self.assertTrue(Event.objects.filter(action__startswith='Аварийный сброс 2FA').exists())

    def test_mismatched_certificate_key_is_rejected(self):
        with TemporaryDirectory() as directory, override_settings(LOCAL_TLS_DIR=Path(directory)/'tls',
            LOCAL_TLS_CONFIG=Path(directory)/'local-https.json', HTTPS_MODE=True, LOCAL_TLS=True):
            local_tls.prepare_local_https()
            key = ec.generate_private_key(ec.SECP256R1())
            local_tls.paths()[1].write_bytes(key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            self.assertFalse(local_tls.certificate_info()['valid'])
            with self.assertRaises(CommandError):
                call_command('runhttps', stdout=StringIO())


class SecurityBackupTests(TestCase):
    def test_snapshot_does_not_roll_back_current_mfa_policy(self):
        admin, _, _, _, _, _, _ = seed()
        item = AdminFactor.objects.create(user=admin, secret=factor.create_secret(admin.pk), confirmed=True)
        old_codes = factor.new_recovery_codes(item)
        SecurityPolicy.objects.create(pk=1, mfa_scope='admins')
        saved = backups.create_backup(admin, 'До изменения политики')
        data = backups.read_backup(saved)
        self.assertIn('registry.recoverycode', {row['model'] for row in data['fixture']})
        new_codes = factor.new_recovery_codes(item)
        SecurityPolicy.objects.filter(pk=1).update(mfa_scope='all')
        backups.restore_backup(saved, admin, ArchiveState.objects.get(pk=1).sequence)
        self.assertEqual(SecurityPolicy.objects.get(pk=1).mfa_scope, 'all')
        self.assertTrue(RecoveryCode.objects.filter(digest=sha256(new_codes[0].replace('-', '').encode()).hexdigest()).exists())
        self.assertFalse(RecoveryCode.objects.filter(digest=sha256(old_codes[0].replace('-', '').encode()).hexdigest()).exists())

    def test_old_backup_schema_still_readable(self):
        admin, *_ = seed()
        saved = backups.create_backup(admin, 'Совместимость')
        data = backups.read_backup(saved)
        for schema in ('archive-v4.1', 'archive-v5.0'):
            data['schema'] = schema
            decoded = backups.decode_payload(backups.encode_payload(data))
            self.assertEqual(decoded['schema'], schema)
