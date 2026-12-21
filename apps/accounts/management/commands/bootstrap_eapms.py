"""Management command to bootstrap initial SYSTEM_ADMIN and baseline objects."""
import os

from django.core.management.base import BaseCommand

from apps.accounts.models import User, UserRole


class Command(BaseCommand):
    help = "Idempotently bootstrap initial EAPMS SYSTEM_ADMIN user."

    def add_arguments(self, parser):
        parser.add_argument("--username", default=os.environ.get("EAPMS_ADMIN_USERNAME", "admin"))
        parser.add_argument("--email", default=os.environ.get("EAPMS_ADMIN_EMAIL", "admin@company.local"))
        parser.add_argument("--password", default=os.environ.get("EAPMS_ADMIN_PASSWORD", ""))

    def handle(self, *args, **options):
        username = options["username"]
        email = options["email"]
        password = options["password"]

        user, created = User.objects.get_or_create(
            username=username,
            defaults={
                "email": email,
                "role": UserRole.SYSTEM_ADMIN,
                "is_staff": True,
                "is_superuser": True,
                "can_view_video": True,
            },
        )
        if created:
            if not password:
                self.stderr.write("WARNING: EAPMS_ADMIN_PASSWORD not set; admin user created with unusable password.")
                user.set_unusable_password()
            else:
                user.set_password(password)
            user.save()
            self.stdout.write(self.style.SUCCESS(f"Created SYSTEM_ADMIN user '{username}'."))
        else:
            self.stdout.write(f"User '{username}' already exists; skipping.")
