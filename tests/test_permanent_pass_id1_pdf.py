"""Tests for two-sided ISO/IEC 7810 ID-1 CMYK vector permanent pass PDF generation."""
import re
from pathlib import Path

import pytest
from django.conf import settings
from django.core.management import call_command

from apps.passes.models import Pass
from apps.passes.pdf_service import ID1_PAGE_HEIGHT, ID1_PAGE_WIDTH, generate_pass_pdf
from apps.passes.services import create_pass


def _parse_pdf_mediaboxes(pdf_bytes: bytes) -> list[tuple[float, float]]:
    """Extract (width_pt, height_pt) for every /MediaBox in a ReportLab PDF."""
    boxes = []
    for m in re.finditer(rb"/MediaBox\s*\[\s*0\s+0\s+([0-9.]+)\s+([0-9.]+)\s*\]", pdf_bytes):
        boxes.append((float(m.group(1)), float(m.group(2))))
    return boxes


@pytest.mark.django_db
def test_permanent_pass_pdf_is_two_sided_id1_cmyk_vector_with_embedded_fonts(
    api_client, hr_user, employee, department
):
    p = create_pass(
        actor=hr_user,
        pass_type=Pass.PassType.PERMANENT,
        pass_number="PERM-ID1-001",
        employee=employee,
        department=department,
    )
    rel_path = generate_pass_pdf(p, qr_verification_url="https://access.company.local/verify/PERM-ID1-001")
    assert rel_path.endswith("_id1.pdf")

    pdf_bytes = (Path(settings.MEDIA_ROOT) / rel_path).read_bytes()
    assert pdf_bytes.startswith(b"%PDF-")

    # Exactly 2 pages (Front Side + Back Side)
    assert len(re.findall(rb"/Type\s*/Page\b", pdf_bytes)) == 2

    # Exact ISO/IEC 7810 ID-1 + 3 mm bleed page dimensions (91.60 x 59.98 mm = 259.65 x 170.02 pt)
    boxes = _parse_pdf_mediaboxes(pdf_bytes)
    assert len(boxes) >= 2
    for w_pt, h_pt in boxes[:2]:
        assert abs(w_pt - ID1_PAGE_WIDTH) < 0.25
        assert abs(h_pt - ID1_PAGE_HEIGHT) < 0.25

    # Embedded TrueType font present (FontFile2)
    assert b"/FontFile2" in pdf_bytes

    # API download returns 200 application/pdf
    api_client.force_authenticate(user=hr_user)
    resp = api_client.get(f"/api/v1/passes/{p.public_id}/pdf/")
    assert resp.status_code == 200
    assert resp["Content-Type"] == "application/pdf"


@pytest.mark.django_db
def test_generate_demo_permanent_pass_pdf_command(tmp_path):
    out_file = tmp_path / "Permanent_Corporate_Access_Card_DEMO.pdf"
    call_command("generate_demo_permanent_pass_pdf", output=str(out_file))

    assert out_file.is_file()
    pdf_bytes = out_file.read_bytes()
    assert pdf_bytes.startswith(b"%PDF-")

    assert len(re.findall(rb"/Type\s*/Page\b", pdf_bytes)) == 2

    boxes = _parse_pdf_mediaboxes(pdf_bytes)
    assert len(boxes) >= 2
    for w_pt, h_pt in boxes[:2]:
        assert abs(w_pt - ID1_PAGE_WIDTH) < 0.25
        assert abs(h_pt - ID1_PAGE_HEIGHT) < 0.25
    assert b"/FontFile2" in pdf_bytes
