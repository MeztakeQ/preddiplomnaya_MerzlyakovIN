"""Проверки границ доступа, переключения снимков и восстановления после потери базы."""
from hashlib import sha256
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from django.conf import settings
from django.contrib.auth.models import Group, Permission, User
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import Client, TestCase, TransactionTestCase, override_settings
from django.urls import reverse

from . import backups
from .catalog import visible_documents
from .crypto import protect
from .models import (Access, ArchiveState, Backup, BackupEvent, Bookmark, Department,
                     Document, Event, IntegrityRun, SavedView, Version)


def seed():
    admin = User.objects.create_superuser('owner', password='Archive-test!9845')
    employee = User.objects.create_user('reader', password='Reader-test!9845')
    staff = User.objects.create_user('keeper')
    staff.groups.add(Group.objects.create(name='Архивариусы'))
    department = Department.objects.create(name='Лаборатория')
    department.members.add(employee, staff)
    doc = Document.objects.create(number='МИ-101', title='Методика', kind='Методика', department=department)
    raw = (Path(__file__).parent / 'sample/method.pdf').read_bytes()
    version = Version.objects.create(document=doc, revision=1, content=protect(raw, doc.pk, 1),
                                     digest=sha256(raw).hexdigest(), author=staff)
    ArchiveState.objects.get_or_create(pk=1)
    return admin, employee, staff, department, doc, version, raw


class WorkspaceTests(TestCase):
    def setUp(self):
        self.admin, self.employee, self.staff, self.department, self.doc, self.version, self.raw = seed()
        self.client.force_login(self.admin)

    def snapshot(self, label='Исходное состояние'):
        return backups.create_backup(self.admin, label)

    def upload_version(self):
        return self.client.post(reverse('new_version', args=[self.doc.pk]), {
            'file': SimpleUploadedFile('revision.pdf', self.raw)})

    def test_all_new_screens_render(self):
        item = self.snapshot()
        for name, args in [('backups', []), ('backup_detail', [item.pk]), ('security_center', []),
                           ('compare_versions', [self.doc.pk]), ('my_access', []), ('catalog', [])]:
            self.assertEqual(self.client.get(reverse(name, args=args)).status_code, 200, name)
        self.assertContains(self.client.get('/'), 'Сохранить подборку')

    def test_official_label_requires_independent_permission_and_department(self):
        self.doc.level = 'official'; self.doc.save()
        Access.objects.create(user=self.employee, version=self.version, state='approved')
        self.client.force_login(self.employee)
        url = reverse('download', args=[self.version.pk])
        self.assertEqual(self.client.get(url).status_code, 404)
        self.employee.user_permissions.add(Permission.objects.get(codename='read_confidential'))
        self.assertEqual(self.client.get(url).status_code, 404)
        self.employee.user_permissions.add(Permission.objects.get(codename='read_official'))
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200); response.close()
        self.department.members.remove(self.employee)
        self.assertEqual(self.client.get(url).status_code, 404)
        self.client.force_login(self.admin)
        response = self.client.post(reverse('upload'), {'number': 'ДСП-9', 'title': 'Закрытый документ',
            'kind': 'Методика', 'level': 'official', 'file': SimpleUploadedFile('x.pdf', self.raw)})
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'выберите подразделение')
        self.assertFalse(Document.objects.filter(number='ДСП-9').exists())
        self.client.force_login(self.staff)
        response = self.client.post(reverse('upload'), {'number': 'ДСП-9', 'title': 'Закрытый документ',
            'department': self.department.pk, 'kind': 'Методика', 'level': 'official',
            'file': SimpleUploadedFile('x.pdf', self.raw)})
        self.assertEqual(response.status_code, 200)
        self.assertFalse(Document.objects.filter(number='ДСП-9').exists())

    def test_backup_routes_admin_only_and_post_only(self):
        item = self.snapshot()
        for person in (self.employee, self.staff):
            self.client.force_login(person)
            for name, args, method in [('backups', [], 'get'), ('backup_detail', [item.pk], 'get'),
                ('backup_create', [], 'post'), ('backup_import', [], 'post'), ('backup_restore', [item.pk], 'post'),
                ('backup_download', [item.pk], 'post'), ('backup_verify', [item.pk], 'post'),
                ('check_integrity', [], 'post'), ('security_center', [], 'get')]:
                self.assertEqual(getattr(self.client, method)(reverse(name, args=args)).status_code, 403, name)
        self.client.force_login(self.admin)
        self.assertEqual(self.client.get(reverse('backup_restore', args=[item.pk])).status_code, 405)
        self.assertEqual(self.client.get(reverse('backup_create')).status_code, 405)
        self.assertEqual(self.client.get(reverse('backup_download', args=[item.pk])).status_code, 405)

    def test_csrf_and_reauthentication_protect_backup_actions(self):
        item = self.snapshot()
        client = Client(enforce_csrf_checks=True); client.force_login(self.admin)
        self.assertEqual(client.post(reverse('backup_restore', args=[item.pk]), {
            'password': 'Archive-test!9845', 'acknowledge': 'on', 'sequence': 0}).status_code, 403)
        url = reverse('backup_download', args=[item.pk])
        self.assertEqual(self.client.post(url, {'password': 'wrong'}).status_code, 302)
        response = self.client.post(url, {'password': 'Archive-test!9845'})
        self.assertEqual(response.status_code, 200)
        blob = b''.join(response.streaming_content)
        self.assertEqual(blob, bytes(item.payload))
        self.assertEqual(response['Cache-Control'], 'private, no-store')
        self.assertIn('.earc', response['Content-Disposition'])
        self.assertNotIn(b'"fixture"', blob)
        self.assertNotIn(self.raw, blob)
        self.assertEqual(backups.decode_payload(blob)['active_documents'], [self.doc.pk])
        self.assertTrue(BackupEvent.objects.filter(action='Скачана резервная копия').exists())

    def test_roundtrip_switch_preserves_users_audit_and_safety_copy(self):
        first = self.snapshot()
        item = Access.objects.create(user=self.employee, version=self.version, state='approved')
        self.upload_version()
        second = self.snapshot('После новой редакции')
        marker = Event.objects.create(actor=self.admin, action='Событие после сохранения')
        later_user = User.objects.create_user('joined-later')
        self.employee.user_permissions.add(Permission.objects.get(codename='read_trade_secret'))
        self.doc.level = 'secret'; self.doc.save()
        safety = backups.restore_backup(first, self.admin, ArchiveState.objects.get(pk=1).sequence)
        self.assertEqual(safety.kind, 'safety')
        self.assertEqual(Version.objects.filter(is_active=True).count(), 1)
        self.assertEqual(Version.objects.count(), 2)  # Более новая версия не уничтожена.
        self.assertTrue(Event.objects.filter(pk=marker.pk).exists())
        self.assertTrue(User.objects.filter(pk=later_user.pk).exists())
        self.doc.refresh_from_db(); self.assertEqual(self.doc.level, 'secret')
        item.refresh_from_db(); self.assertEqual(item.state, 'revoked')
        self.assertTrue(User.objects.get(pk=self.employee.pk).has_perm('registry.read_trade_secret'))
        inactive = Version.objects.get(revision=2)
        self.assertEqual(self.client.get(reverse('download', args=[inactive.pk])).status_code, 404)
        backups.restore_backup(second, self.admin, ArchiveState.objects.get(pk=1).sequence)
        self.assertEqual(Version.objects.filter(is_active=True).count(), 2)
        item.refresh_from_db(); self.assertEqual(item.state, 'revoked')
        self.assertEqual(Backup.objects.filter(kind='safety').count(), 2)

    def test_upload_after_restore_never_reuses_revision_or_identifier(self):
        old = self.snapshot(); self.upload_version()
        backups.restore_backup(old, self.admin, ArchiveState.objects.get(pk=1).sequence)
        self.upload_version()
        self.assertEqual(list(Version.objects.order_by('revision').values_list('revision', flat=True)), [1, 2, 3])
        self.assertEqual(set(Version.objects.filter(is_active=True).values_list('revision', flat=True)), {1, 3})
        self.assertIsNone(ArchiveState.objects.get(pk=1).restored_from)

    def test_corrupt_backup_cannot_change_data_or_create_safety(self):
        item = self.snapshot()
        blob = bytearray(item.payload); blob[-1] ^= 1
        item.payload = bytes(blob); item.digest = sha256(blob).hexdigest(); item.save()
        before = list(Version.objects.values_list('is_active', 'content'))
        with self.assertRaises(backups.BackupError):
            backups.restore_backup(item, self.admin, 0)
        self.assertEqual(before, list(Version.objects.values_list('is_active', 'content')))
        self.assertEqual(Backup.objects.count(), 1)
        self.client.post(reverse('backup_verify', args=[item.pk]))
        item.refresh_from_db(); self.assertEqual(item.status, 'damaged')

    def test_inner_file_corruption_rejected_even_with_valid_container(self):
        item = self.snapshot(); data = backups.read_backup(item)
        for row in data['fixture']:
            if row['model'] == 'registry.version': row['fields']['digest'] = '0' * 64
        blob = backups.encode_payload(data)
        item.payload = blob; item.digest = sha256(blob).hexdigest(); item.save()
        with self.assertRaises(backups.BackupError): backups.restore_backup(item, self.admin, 0)
        self.assertTrue(Document.objects.get(pk=self.doc.pk).is_active)

    def test_stale_confirmation_rejected(self):
        item = self.snapshot(); old_sequence = ArchiveState.objects.get(pk=1).sequence
        self.upload_version()
        response = self.client.post(reverse('backup_restore', args=[item.pk]),
            {'password': 'Archive-test!9845', 'acknowledge': 'on', 'sequence': old_sequence})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(Version.objects.filter(is_active=True).count(), 2)
        self.assertFalse(Backup.objects.filter(kind='safety').exists())

    @override_settings(ARCHIVE_BACKUP_QUOTA_BYTES=1)
    def test_quota_failure_creates_no_partial_backup(self):
        with self.assertRaises(backups.BackupError): self.snapshot()
        self.assertEqual(Backup.objects.count(), 0)

    def test_safety_backup_failure_rolls_back_restoration(self):
        item = self.snapshot(); self.upload_version()
        with override_settings(ARCHIVE_BACKUP_QUOTA_BYTES=item.size):
            with self.assertRaises(backups.BackupError):
                backups.restore_backup(item, self.admin, ArchiveState.objects.get(pk=1).sequence)
        self.assertEqual(Version.objects.filter(is_active=True).count(), 2)
        self.assertEqual(Backup.objects.count(), 1)

    def test_import_valid_foreign_and_wrong_key(self):
        item = self.snapshot()
        imported = backups.import_backup(self.admin, bytes(item.payload), 'С носителя')
        self.assertEqual(imported.kind, 'import')
        data = backups.read_backup(item); data['database_id'] = str(uuid4())
        with self.assertRaises(backups.BackupError):
            backups.import_backup(self.admin, backups.encode_payload(data), 'Чужая база')
        with patch('registry.backups.backup_key', return_value=b'Z' * 32):
            with self.assertRaises(backups.BackupError): backups.read_backup(item)
        response = self.client.post(reverse('backup_import'), {'label': 'Импорт через форму',
            'file': SimpleUploadedFile('saved.earc', bytes(item.payload))})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(Backup.objects.count(), 3)

    @override_settings(ARCHIVE_BACKUP_MAX_BYTES=100)
    def test_export_size_limit(self):
        with self.assertRaises(backups.BackupError): self.snapshot()
        self.assertFalse(Backup.objects.exists())

    def test_automatic_copy_command_is_logged(self):
        call_command('create_archive_snapshot', label='Ежедневная', stdout=StringIO())
        item = Backup.objects.get(); self.assertEqual(item.kind, 'automatic')
        self.assertIsNone(item.actor)
        self.assertTrue(BackupEvent.objects.filter(backup=item, success=True).exists())

    def test_bookmarks_and_saved_views_are_personal_and_respect_access(self):
        self.client.force_login(self.employee)
        self.client.post(reverse('bookmark', args=[self.doc.pk]))
        self.assertContains(self.client.get('/?favorites=1'), self.doc.title)
        self.client.post(reverse('save_view'), {'name': '<script>bad</script>', 'q': self.doc.title,
                                              'sort': 'title', 'redirect': '//evil.test'})
        saved = SavedView.objects.get()
        self.assertNotIn('redirect', saved.filters)
        self.assertContains(self.client.get('/'), '&lt;script&gt;bad&lt;/script&gt;')
        self.doc.level = 'secret'; self.doc.save()
        hidden = self.client.get('/?favorites=1')
        self.assertEqual(hidden.context['documents'].paginator.count, 0)
        self.assertNotContains(hidden, self.doc.number)
        self.assertEqual(self.client.post(reverse('bookmark', args=[self.doc.pk])).status_code, 404)
        self.client.force_login(self.staff)
        self.assertFalse(Bookmark.objects.filter(user=self.staff).exists())
        self.assertEqual(self.client.post(reverse('delete_view', args=[saved.pk])).status_code, 404)

    def test_compare_requires_grant_for_both_versions(self):
        self.upload_version(); second = Version.objects.get(revision=2)
        self.client.force_login(self.employee)
        url = reverse('compare_versions', args=[self.doc.pk])
        params = {'left': self.version.pk, 'right': second.pk}
        self.assertEqual(self.client.get(url, params).status_code, 403)
        Access.objects.create(user=self.employee, version=self.version, state='approved')
        self.assertEqual(self.client.get(url, params).status_code, 403)
        Access.objects.create(user=self.employee, version=second, state='approved')
        self.assertContains(self.client.get(url, params), 'Файлы полностью совпадают')
        second.content = b'broken'; second.save()
        self.assertContains(self.client.get(url, params), 'Не удалось проверить')

    def test_integrity_report_detects_corruption(self):
        Version.objects.filter(pk=self.version.pk).update(content=b'broken')
        self.client.post(reverse('check_integrity'))
        run = IntegrityRun.objects.get()
        self.assertEqual(run.checked, 1)
        self.assertEqual(run.failures[0]['version'], self.version.pk)
        self.assertContains(self.client.get(reverse('security_center')), 'ошибка проверки')


class DisasterRecoveryTests(TransactionTestCase):
    def test_system_recovery_into_empty_database(self):
        admin, reader, staff, department, doc, version, raw = seed()
        from .factor import create_secret, new_recovery_codes, secret_for
        from .models import AdminFactor, RecoveryCode, SecurityPolicy, SecurityProfile, Enrollment
        factor = AdminFactor.objects.create(user=admin, secret=create_secret(admin.pk), confirmed=True)
        expected_secret = secret_for(factor)
        new_recovery_codes(factor)
        SecurityPolicy.objects.create(pk=1, mfa_scope='admins')
        SecurityProfile.objects.create(user=admin)
        SecurityProfile.objects.create(user=reader, must_change_password=True)
        Enrollment.objects.create(user=reader, source='admin', state='approved', reviewed_by=admin,
                                  requested_department=department.name)
        reader.user_permissions.add(Permission.objects.get(codename='read_official'))
        item = backups.create_backup(admin, 'Аварийная копия')
        database_id = ArchiveState.objects.get(pk=1).database_id
        with TemporaryDirectory(dir=settings.BASE_DIR) as directory:
            path = Path(directory) / 'restore.earc'; path.write_bytes(bytes(item.payload))
            # Рабочую базу эта команда не может перезаписать.
            with self.assertRaises(CommandError): call_command('restore_archive_system', path, stdout=StringIO())
            call_command('flush', interactive=False, stdout=StringIO())  # Только изолированная тестовая БД.
            call_command('restore_archive_system', path, stdout=StringIO())
        restored = User.objects.get(username='owner')
        self.assertTrue(restored.check_password('Archive-test!9845'))
        restored_factor = AdminFactor.objects.get(user=restored)
        self.assertEqual(secret_for(restored_factor), expected_secret)
        self.assertEqual(RecoveryCode.objects.filter(factor=restored_factor, used_at=None).count(), 8)
        self.assertEqual(SecurityPolicy.objects.get(pk=1).mfa_scope, 'admins')
        self.assertTrue(User.objects.get(username='reader').has_perm('registry.read_official'))
        self.assertTrue(SecurityProfile.objects.get(user__username='reader').must_change_password)
        self.assertEqual(Enrollment.objects.get(user__username='reader').source, 'admin')
        self.assertEqual(ArchiveState.objects.get(pk=1).database_id, database_id)
        self.assertEqual(Document.objects.filter(is_active=True).count(), 1)
        from .crypto import reveal
        recovered = Version.objects.get(pk=version.pk)
        self.assertEqual(reveal(recovered.content, recovered.document_id, recovered.revision), raw)
        self.assertTrue(Department.objects.get(pk=department.pk).members.filter(username='reader').exists())
