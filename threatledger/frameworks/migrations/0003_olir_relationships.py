"""Rename crosswalk relationships to NIST OLIR terms: equivalent → equal, related → intersect."""

from django.db import migrations

RENAMES = {"equivalent": "equal", "related": "intersect"}


def forwards(apps, schema_editor):
    mapping = apps.get_model("frameworks", "RequirementMapping")
    for old, new in RENAMES.items():
        mapping.objects.filter(relationship=old).update(relationship=new)


def backwards(apps, schema_editor):
    mapping = apps.get_model("frameworks", "RequirementMapping")
    for old, new in RENAMES.items():
        mapping.objects.filter(relationship=new).update(relationship=old)
    mapping.objects.filter(relationship="not_related").delete()


class Migration(migrations.Migration):
    dependencies = [("frameworks", "0002_libraries")]
    operations = [migrations.RunPython(forwards, backwards)]
