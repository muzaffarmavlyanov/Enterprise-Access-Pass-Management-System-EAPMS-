"""Management command to generate the demonstration Permanent_Corporate_Access_Card_DEMO.pdf."""
import os
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand

from apps.passes.pdf_service import render_permanent_id1_card_pdf


class Command(BaseCommand):
    help = "Generate Permanent_Corporate_Access_Card_DEMO.pdf (two-sided ISO/IEC 7810 ID-1 CMYK vector SAMPLE card)."

    def add_arguments(self, parser):
        parser.add_argument(
            "--output",
            default=str(Path(settings.BASE_DIR).parent / "Permanent_Corporate_Access_Card_DEMO.pdf"),
            help="Destination path for the generated DEMO PDF file.",
        )

    def handle(self, *args, **options):
        out_path = Path(options["output"]).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)

        render_permanent_id1_card_pdf(
            output_path=out_path,
            full_name="MUZAFFAR MAVLYANOV",
            organization="DEMO CORPORATE ORGANIZATION",
            pass_number="PERM-2026-000001",
            public_id="PERM-2026-000001",
            valid_until_label="31.12.2027",
            qr_verification_url="https://access.example.com/verify/PERM-2026-000001",
            photo_path=None,
            status_label="PERMANENT",
            is_sample=True,
        )
        os.chmod(out_path, 0o644)
        self.stdout.write(self.style.SUCCESS(f"Generated DEMO permanent pass PDF: {out_path}"))
