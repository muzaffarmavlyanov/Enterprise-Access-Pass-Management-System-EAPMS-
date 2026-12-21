"""Tests for Employee/Visitor directory CRUD and secure private file upload/serving."""
from pathlib import Path

import pytest
from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile

from apps.passes.storage import validate_uploaded_file


@pytest.mark.django_db
def test_directory_crud_and_role_checks(api_client, hr_user, reception_user, viewer_user, department):
    api_client.force_authenticate(user=hr_user)
    emp_resp = api_client.post(
        "/api/v1/employees/",
        {
            "full_name": "Сидоров Алексей",
            "employee_code": "EMP-777",
            "position": "Аналитик",
            "department": str(department.pk),
        },
    )
    assert emp_resp.status_code == 201

    api_client.force_authenticate(user=reception_user)
    vis_resp = api_client.post(
        "/api/v1/visitors/",
        {"full_name": "Гость Тестовый", "organization": "ООО Тест"},
    )
    assert vis_resp.status_code == 201

    # Viewer cannot create employee or visitor
    api_client.force_authenticate(user=viewer_user)
    assert api_client.post("/api/v1/visitors/", {"full_name": "X", "organization": "Y"}).status_code == 403


@pytest.mark.security
@pytest.mark.django_db
def test_private_media_denies_unauthenticated_and_path_traversal(api_client, viewer_user, sec_admin):
    target_dir = Path(settings.MEDIA_ROOT) / "generated_pdfs"
    target_dir.mkdir(parents=True, exist_ok=True)
    sample = target_dir / "sample.pdf"
    sample.write_bytes(b"%PDF-1.4\n%test\n")

    # Unauthenticated denied
    assert api_client.get("/api/v1/media/generated_pdfs/sample.pdf").status_code == 403

    # Viewer denied
    api_client.force_authenticate(user=viewer_user)
    assert api_client.get("/api/v1/media/generated_pdfs/sample.pdf").status_code == 403

    # Security admin allowed
    api_client.force_authenticate(user=sec_admin)
    ok_resp = api_client.get("/api/v1/media/generated_pdfs/sample.pdf")
    assert ok_resp.status_code == 200

    # Path traversal blocked
    trav_resp = api_client.get("/api/v1/media/generated_pdfs/../../manage.py")
    assert trav_resp.status_code in (400, 403, 404)


def test_malicious_file_upload_rejected():
    bad_ext = SimpleUploadedFile("shell.php", b"<?php echo 1;", content_type="application/x-php")
    with pytest.raises(ValidationError):
        validate_uploaded_file(bad_ext, allow_pdf=True)

    spoofed_png = SimpleUploadedFile("fake.png", b"NOT_A_PNG_HEADER", content_type="image/png")
    with pytest.raises(ValidationError):
        validate_uploaded_file(spoofed_png, allow_pdf=False)

    import io
    from types import SimpleNamespace

    buf = io.BytesIO(b"\x89PNG\r\n\x1a\n1234")
    traversal_file = SimpleNamespace(
        name="../evil.png",
        size=12,
        content_type="image/png",
        read=buf.read,
        seek=buf.seek,
        tell=buf.tell,
    )
    with pytest.raises(ValidationError):
        validate_uploaded_file(traversal_file, allow_pdf=False)
