from django.contrib.auth.models import Group, User
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from django.urls import reverse
from pathlib import Path

from .models import Access, Document, Event, Version


class ArchiveTests(TestCase):
    def setUp(self):
        self.staff = User.objects.create_user("archivist")
        self.staff.groups.add(Group.objects.create(name="Архивариусы"))
        self.employee = User.objects.create_user("employee")
        self.other = User.objects.create_user("other")
        self.data = (Path(__file__).parent / "sample" / "method.pdf").read_bytes()
        self.client.force_login(self.staff)
        response = self.client.post(reverse("upload"), {
            "number": "МИ-01", "title": "Учебная методика", "kind": "Методика", "level": "internal", "file": self.pdf()})
        self.assertEqual(response.status_code, 302)
        self.v = Version.objects.get()
        self.download = reverse("download", args=[self.v.pk])

    def pdf(self):
        return SimpleUploadedFile("test.pdf", self.data, content_type="application/pdf")

    def test_request_approval_version_isolation_and_revocation(self):
        self.client.force_login(self.employee)
        self.assertEqual(self.client.get(self.download).status_code, 403)
        url = reverse("apply", args=[self.v.pk])
        self.client.post(url)
        self.client.post(url)
        item = Access.objects.get()
        self.assertEqual(self.client.post(reverse("decide", args=[item.pk, "approve"])).status_code, 403)
        self.client.force_login(self.staff)
        self.client.post(reverse("decide", args=[item.pk, "approve"]))
        self.client.post(reverse("new_version", args=[self.v.document_id]), {"file": self.pdf()})
        self.client.force_login(self.employee)
        self.assertEqual(b"".join(self.client.get(self.download).streaming_content), self.data)
        latest = Version.objects.get(revision=2)
        self.assertEqual(self.client.get(reverse("download", args=[latest.pk])).status_code, 403)
        self.client.force_login(self.other)
        self.assertEqual(self.client.get(self.download).status_code, 403)
        self.client.force_login(self.staff)
        self.client.post(reverse("decide", args=[item.pk, "revoke"]))
        self.client.force_login(self.employee)
        self.assertEqual(self.client.get(self.download).status_code, 403)
        self.assertTrue(Event.objects.filter(action="Отказ в скачивании", actor=self.employee).exists())

    def test_invalid_pdf(self):
        self.client.post(reverse("new_version", args=[self.v.document_id]),
                         {"file": SimpleUploadedFile("fake.pdf", b"invalid")})
        self.assertEqual(Version.objects.count(), 1)

    def test_integrity(self):
        Version.objects.update(content=b"oops")
        self.assertEqual(self.client.get(self.download).status_code, 409)

    def test_screens(self):
        for url in ["/", "/requests/", "/events/", "/documents/new/", reverse("detail", args=[self.v.document_id])]:
            self.assertEqual(self.client.get(url).status_code, 200)
        self.client.force_login(self.employee)
        for url in ["/events/", "/documents/new/"]:
            self.assertEqual(self.client.get(url).status_code, 403)
        self.client.logout()
        self.assertRedirects(self.client.get("/"), "/login/?next=/")


class DepartmentTests(TestCase):
    def setUp(self):
        from django.core.management import call_command
        from io import StringIO
        from .models import Department

        call_command("demo", stdout=StringIO())
        self.reader = User.objects.get(username="employee")
        self.archivist = User.objects.get(username="archivist")
        self.outsider = User.objects.create_user("external")
        self.outsider.groups.add(Group.objects.get(name="Архивариусы"))
        self.department = Department.objects.create(name="Отдел испытаний")
        self.department.members.add(self.reader, self.archivist)
        self.doc = Document.objects.get(number="МИ-001")
        self.doc.department = self.department
        self.doc.save()
        self.version = self.doc.versions.first()
        self.client.force_login(self.reader)
        self.client.post(reverse("apply", args=[self.version.pk]))
        self.item = Access.objects.get(version=self.version, user=self.reader)

    def test_hidden_metadata_and_endpoints(self):
        from io import BytesIO
        from openpyxl import load_workbook

        self.client.force_login(self.outsider)
        for url in ["/", "/requests/", "/events/"]:
            self.assertNotContains(self.client.get(url), self.doc.number)
        self.assertContains(self.client.get("/?q=МИ-001"), "Документы не найдены")
        for route, pk in [("detail", self.doc.pk), ("download", self.version.pk), ("new_version", self.doc.pk)]:
            self.assertEqual(self.client.get(reverse(route, args=[pk])).status_code, 404)
        self.assertEqual(self.client.post(reverse("apply", args=[self.version.pk])).status_code, 404)
        self.assertEqual(self.client.post(reverse("decide", args=[self.item.pk, "approve"])).status_code, 404)
        file = self.client.get(reverse("export_registry"))
        book = load_workbook(BytesIO(b"".join(file.streaming_content)))
        self.assertNotIn(self.doc.number, [r[0] for r in book.active.values])

    def test_filtered_export_and_receipt(self):
        from docx import Document as WordDocument
        from io import BytesIO
        from openpyxl import load_workbook

        self.client.force_login(self.archivist)
        self.client.post(reverse("decide", args=[self.item.pk, "approve"]))
        self.client.force_login(self.reader)
        self.assertContains(self.client.get("/?status=approved"), self.doc.number)
        self.assertNotContains(self.client.get("/?status=pending"), self.doc.number)
        self.assertNotContains(self.client.get("/requests/?state=pending"), self.doc.number)
        result = self.client.get("/export/registry.xlsx?q=МИ-001")
        book = load_workbook(BytesIO(b"".join(result.streaming_content)))
        self.assertEqual(list(book.active.values)[1][0], self.doc.number)
        self.client.get(reverse("download", args=[self.version.pk])).close()
        event = Event.objects.get(action="Файл выдан", actor=self.reader)
        url = reverse("receipt", args=[event.pk])
        self.assertEqual(self.client.get(url).status_code, 403)
        self.client.force_login(self.outsider)
        self.assertEqual(self.client.get(url).status_code, 404)
        self.client.force_login(self.archivist)
        receipt = WordDocument(BytesIO(b"".join(self.client.get(url).streaming_content)))
        content = " ".join(p.text for p in receipt.paragraphs)
        for value in [self.reader.username, self.doc.number, self.version.digest]:
            self.assertIn(value, content)
        self.department.members.remove(self.reader)
        self.client.force_login(self.reader)
        self.assertEqual(self.client.get(reverse("download", args=[self.version.pk])).status_code, 404)


class SecurityTests(TestCase):
    def setUp(self):
        from django.core.management import call_command
        from io import StringIO

        call_command("demo", stdout=StringIO())
        self.admin = User.objects.get(username="administrator")
        self.reader = User.objects.get(username="employee")
        self.doc = Document.objects.get(number="ТО-003")
        self.doc.level = Document.Level.SECRET
        self.doc.save()
        self.version = self.doc.versions.first()
        self.url = reverse("download", args=[self.version.pk])

    def test_tiers_apply_before_version_grant(self):
        from django.contrib.auth.models import Permission
        item = Access.objects.get(user=self.reader, version=self.version)
        item.state = Access.Status.APPROVED
        item.save()
        self.client.force_login(self.reader)
        self.assertNotContains(self.client.get("/"), self.doc.title)
        self.assertEqual(self.client.get(self.url).status_code, 404)
        self.reader.user_permissions.add(Permission.objects.get(codename="read_confidential"))
        self.assertEqual(self.client.get(self.url).status_code, 404)
        self.reader.user_permissions.add(Permission.objects.get(codename="read_trade_secret"))
        self.assertEqual(self.client.get(self.url).status_code, 200)
        self.doc.department.members.remove(self.reader)
        self.assertEqual(self.client.get(self.url).status_code, 404)

    def test_global_admin_and_encrypted_storage(self):
        from cryptography.exceptions import InvalidTag
        from .crypto import reveal
        self.client.force_login(self.admin)
        self.assertContains(self.client.get("/"), self.doc.title)
        data = b"".join(self.client.get(self.url).streaming_content)
        self.assertTrue(data.startswith(b"%PDF"))
        self.assertNotEqual(data, bytes(self.version.content))
        with self.assertRaises(InvalidTag):
            reveal(self.version.content, self.doc.pk, self.version.revision + 1)
        self.assertContains(self.client.get("/events/?q=Файл"), "Файл выдан")
        self.assertEqual(self.client.get("/team/registrations/").status_code, 200)

    def test_registration_requires_review(self):
        from .models import Enrollment
        payload = {"username": "new.researcher", "first_name": "Анна", "last_name": "Соколова",
                   "requested_department": "Лаборатория", "password1": "Study-9xq!F42-rDs",
                   "password2": "Study-9xq!F42-rDs", "is_superuser": "1"}
        self.assertEqual(self.client.post("/register/", payload).status_code, 302)
        entry = Enrollment.objects.get()
        self.assertFalse(entry.user.is_active)
        self.assertFalse(self.client.login(username="new.researcher", password=payload["password1"]))
        self.client.force_login(self.reader)
        url = reverse("review", args=[entry.pk])
        self.assertEqual(self.client.post(url, {"decision": "approved"}).status_code, 403)
        self.client.force_login(self.admin)
        self.assertEqual(self.client.post(url, {"decision": "approved", "department": self.doc.department_id}).status_code, 302)
        self.assertTrue(self.client.login(username="new.researcher", password=payload["password1"]))
        entry.user.refresh_from_db()
        self.assertFalse(entry.user.is_staff or entry.user.is_superuser)
        self.assertEqual(self.client.get(self.url).status_code, 404)

    def test_registration_throttle(self):
        for _ in range(8):
            self.assertEqual(self.client.post("/register/", {}).status_code, 200)
        self.assertEqual(self.client.post("/register/", {}).status_code, 429)

    def test_registration_denial(self):
        from .models import Enrollment
        user = User.objects.create_user("candidate", is_active=False)
        entry = Enrollment.objects.create(user=user, requested_department="Отдел")
        self.client.force_login(self.admin)
        url = reverse("review", args=[entry.pk])
        self.assertEqual(self.client.post(url, {"decision": "denied"}).status_code, 302)
        self.assertEqual(self.client.post(url, {"decision": "approved"}).status_code, 404)
        user.refresh_from_db()
        self.assertFalse(user.is_active)

    def test_admin_second_factor_and_replay(self):
        import pyotp
        from django.test import override_settings
        self.admin.set_password("Mfa-test-admin!5827")
        self.admin.save()
        with override_settings(REQUIRE_ADMIN_FACTOR=True):
            self.client.force_login(self.admin)
            self.assertRedirects(self.client.get(self.url), "/account/security/")
            self.assertRedirects(self.client.get("/admin/"), "/account/security/")
            self.client.post("/account/security/begin/", {"password": "Mfa-test-admin!5827"}, HTTP_HOST="localhost")
            secret = self.client.get("/account/security/", HTTP_HOST="localhost").context["secret"]
            code = pyotp.TOTP(secret).now()
            self.assertEqual(self.client.post("/account/security/confirm/", {"code": code}, HTTP_HOST="localhost").status_code, 200)
            self.assertEqual(self.client.get(self.url).status_code, 200)
            self.client.logout()
            self.client.force_login(self.admin)
            self.assertNotContains(self.client.get("/verify/"), secret)
            self.assertEqual(self.client.post("/verify/", {"code": code}).status_code, 200)
            self.assertRedirects(self.client.get(self.url), "/verify/")
