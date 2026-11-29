from hashlib import sha256
from django.db import migrations
from registry.crypto import protect


def encrypt_existing(apps, schema_editor):
    versions = apps.get_model("registry", "Version").objects.using(schema_editor.connection.alias)
    for version in versions.all().iterator(chunk_size=16):
        data = bytes(version.content)
        if sha256(data).hexdigest() != version.digest:
            raise ValueError(f"Контрольная сумма версии {version.pk} не совпала. Миграция отменена.")
        versions.filter(pk=version.pk).update(content=protect(data, version.document_id, version.revision))


class Migration(migrations.Migration):
    dependencies = [("registry", "0003_attemptbucket_enrollment_alter_document_options_and_more")]
    operations = [migrations.RunPython(encrypt_existing)]
