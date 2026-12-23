"""Idempotent management command to seed realistic demo data for EAPMS."""
from datetime import timedelta

from django.core.management.base import BaseCommand
from django.db import transaction
from django.utils import timezone

from apps.access_control.models import (
    AccessController,
    AccessPoint,
    AccessPolicy,
    AccessZone,
    Building,
    Site,
)
from apps.accounts.models import User, UserRole
from apps.departments.models import Department
from apps.employees.models import Employee
from apps.integrations.models import Integration
from apps.passes.models import Pass
from apps.passes.services import create_pass
from apps.visitors.models import Organization, Visitor


MAIN_ORG_DEPARTMENTS = [
    ("HQ-IT", "Департамент информационных технологий"),
    ("HQ-SEC", "Служба экономической и физической безопасности"),
    ("HQ-HR", "Департамент управления персоналом (HR)"),
    ("HQ-OPS", "Административно-хозяйственный отдел"),
    ("HQ-AUD", "Служба внутреннего аудита и комплаенса"),
]

# All 10 EAPMS roles in the main organization with corresponding employee profiles
ROLE_ACCOUNTS = [
    ("demo_sysadmin", UserRole.SYSTEM_ADMIN, "Абдуллаев Рустам Каримович", "EMP-HQ-001", "Системный администратор", "HQ-IT", True),
    ("demo_secadmin", UserRole.SECURITY_ADMIN, "Каримова Дилноза Анваровна", "EMP-HQ-002", "Начальник службы безопасности", "HQ-SEC", True),
    ("demo_registrar", UserRole.PASS_REGISTRAR, "Турсунов Жавлон Бахтиёрович", "EMP-HQ-003", "Ведущий специалист бюро пропусков", "HQ-SEC", False),
    ("demo_orgmgr", UserRole.ORG_MANAGER, "Юсупова Малика Шавкатовна", "EMP-HQ-004", "Менеджер по работе с подрядчиками", "HQ-OPS", False),
    ("demo_hrmgr", UserRole.HR_MANAGER, "Рахимова Нигора Улугбековна", "EMP-HQ-005", "HR-менеджер", "HQ-HR", False),
    ("demo_reception", UserRole.RECEPTION, "Саидова Азиза Фарходовна", "EMP-HQ-006", "Администратор ресепшн", "HQ-OPS", False),
    ("demo_officer", UserRole.SECURITY_OFFICER, "Назаров Бекзод Илхомович", "EMP-HQ-007", "Старший инспектор КПП", "HQ-SEC", False),
    ("demo_acsadmin", UserRole.ACCESS_CONTROL_ADMIN, "Мирзаев Тимур Равшанович", "EMP-HQ-008", "Инженер-администратор СКУД", "HQ-IT", True),
    ("demo_auditor", UserRole.AUDITOR, "Халилов Отабек Шухратович", "EMP-HQ-009", "Внутренний аудитор ИБ", "HQ-AUD", False),
    ("demo_viewer", UserRole.VIEWER, "Исмаилова Зарина Дониёровна", "EMP-HQ-010", "Аналитик-наблюдатель", "HQ-AUD", False),
]

EXTERNAL_ORGANIZATIONS = [
    {
        "code": "INN-301100001",
        "name": "ООО «СтройИнжиниринг Групп»",
        "contact_person": "Алимов Шерзод",
        "phone": "+998712001101",
        "address": "г. Ташкент, ул. Амира Темура, 108",
        "purpose": "Строительно-монтажные и инженерные работы",
        "visitors": [
            "Алимов Шерзод Баходирович",
            "Бабаджанов Сардор Акмалович",
            "Гафуров Дилшод Муродович",
            "Давлатов Фаррух Исмоилович",
            "Ерматов Жасурбек Хамидович",
            "Жураев Санжар Нодирович",
            "Закиров Умиджон Азизович",
            "Ибрагимов Достон Рустамович",
            "Касымов Эльдор Шавкатович",
            "Латипов Бахром Тохирович",
        ],
    },
    {
        "code": "INN-301100002",
        "name": "АО «ТехноСервис Логистика»",
        "contact_person": "Морозова Елена",
        "phone": "+998712002202",
        "address": "г. Ташкент, Сергелийский район, промзона 4",
        "purpose": "Доставка оборудования и сервисное обслуживание",
        "visitors": [
            "Морозова Елена Сергеевна",
            "Никитин Алексей Владимирович",
            "Орлов Дмитрий Андреевич",
            "Петрова Ольга Николаевна",
            "Романов Игорь Викторович",
            "Смирнов Павел Олегович",
            "Тихонова Наталья Игоревна",
            "Усманов Акбар Хасанович",
            "Федоров Максим Евгеньевич",
            "Чернова Анна Дмитриевна",
        ],
    },
    {
        "code": "INN-301100003",
        "name": "ООО «Альфа Безопасность и Связь»",
        "contact_person": "Султанов Камолиддин",
        "phone": "+998712003303",
        "address": "г. Ташкент, ул. Буюк Ипак Йули, 45",
        "purpose": "Пусконаладка систем связи и видеонаблюдения",
        "visitors": [
            "Султанов Камолиддин Азимович",
            "Ташпулатов Аброржон Камилович",
            "Убайдуллаев Фарход Самадович",
            "Файзуллаев Музаффар Алишерович",
            "Хакимов Шохрух Мансурович",
            "Цой Владислав Геннадьевич",
            "Шарипов Азизбек Рахимович",
            "Эргашев Нодирбек Бахтиёрович",
            "Юлдашев Джахонгир Икрамович",
            "Якубов Саидкамол Анварович",
        ],
    },
    {
        "code": "INN-301100004",
        "name": "ООО «ВостокЭнергоМонтаж»",
        "contact_person": "Ким Андрей",
        "phone": "+998712004404",
        "address": "г. Ташкент, ул. Фаргона Йули, 212",
        "purpose": "Регламентное обслуживание электроустановок",
        "visitors": [
            "Ким Андрей Валерьевич",
            "Козлов Сергей Петрович",
            "Лебедев Артём Васильевич",
            "Мамедов Руслан Эльдарович",
            "Новиков Евгений Александрович",
            "Павлова Мария Ивановна",
            "Садыков Талгат Маратович",
            "Тарасов Денис Михайлович",
            "Хамидов Олимжон Кадирович",
            "Шевченко Виктор Юрьевич",
        ],
    },
]


class Command(BaseCommand):
    help = (
        "Idempotently seed demo data: main organization with all 10 RBAC roles, "
        "10 employees with permanent passes, 4 external organizations with 10 visitors each (40 visitors), "
        "and temporary passes for every visitor."
    )

    def add_arguments(self, parser):
        parser.add_argument(
            "--password",
            default="DemoPass123!",
            help="Password for all seeded demo role accounts (default: DemoPass123!).",
        )

    @transaction.atomic
    def handle(self, *args, **options):
        password = options["password"]
        now = timezone.now()

        # 1. Main organization (root department + sub-departments)
        root_dept, _ = Department.objects.get_or_create(
            code="HQ-MAIN",
            defaults={"name": "АО «Центр Технологий» (Главная организация)", "is_active": True},
        )
        dept_map = {"HQ-MAIN": root_dept}
        for code, name in MAIN_ORG_DEPARTMENTS:
            dept, _ = Department.objects.get_or_create(
                code=code,
                defaults={"name": name, "parent": root_dept, "is_active": True},
            )
            dept_map[code] = dept

        # 2. Access control topology & policies + mock integrations
        site, _ = Site.objects.get_or_create(code="SITE-HQ", defaults={"name": "Главный кампус", "address": "г. Ташкент"})
        building, _ = Building.objects.get_or_create(site=site, code="BLD-A", defaults={"name": "Корпус А (Главный)"})
        zone_main, _ = AccessZone.objects.get_or_create(
            building=building,
            code="ZONE-OFFICE",
            defaults={"name": "Основная офисная зона", "all_points_tracked": True},
        )
        zone_srv, _ = AccessZone.objects.get_or_create(
            building=building,
            code="ZONE-SERVER",
            defaults={"name": "Серверная зона", "all_points_tracked": True},
        )
        ctrl, _ = AccessController.objects.get_or_create(
            code="CTRL-MOCK-01",
            defaults={"name": "Главный контроллер СКУД (Mock)", "vendor": "MOCK"},
        )
        AccessPoint.objects.get_or_create(
            code="KPP-MAIN-1",
            defaults={
                "zone": zone_main,
                "controller": ctrl,
                "name": "КПП-1 Центральный вход",
                "vms_camera_id": "CAM-KPP-01",
            },
        )
        AccessPoint.objects.get_or_create(
            code="KPP-SRV-1",
            defaults={
                "zone": zone_srv,
                "controller": ctrl,
                "name": "КПП-2 Серверная",
                "vms_camera_id": "CAM-SRV-01",
            },
        )
        policy_emp, _ = AccessPolicy.objects.get_or_create(
            name="Политика сотрудников (Все зоны)",
            defaults={"enforce_anti_passback": True, "is_active": True},
        )
        policy_emp.allowed_zones.set([zone_main, zone_srv])

        policy_vis, _ = AccessPolicy.objects.get_or_create(
            name="Политика посетителей (Офисная зона)",
            defaults={"enforce_anti_passback": False, "is_active": True},
        )
        policy_vis.allowed_zones.set([zone_main])

        Integration.objects.get_or_create(
            code="demo-mock-acs",
            defaults={
                "name": "Demo Mock ACS Controller",
                "integration_type": Integration.IntegrationType.ACS,
                "adapter_name": "mock_acs",
                "is_mock": True,
                "webhook_secret": "demo-webhook-secret-change-in-production-32b",
            },
        )
        Integration.objects.get_or_create(
            code="demo-mock-vms",
            defaults={
                "name": "Demo Mock VMS Archive",
                "integration_type": Integration.IntegrationType.VMS,
                "adapter_name": "mock_vms",
                "is_mock": True,
                "config": {"base_url": "https://vms.company.local/archive"},
            },
        )

        # 3. All 10 RBAC users + 10 Employees + 10 Permanent Passes
        users_created = 0
        employees_created = 0
        perm_passes_created = 0
        users_by_role: dict[str, User] = {}
        employees_list: list[Employee] = []

        for idx, (username, role, full_name, emp_code, position, dept_code, can_video) in enumerate(ROLE_ACCOUNTS, start=1):
            dept = dept_map[dept_code]
            user, u_created = User.objects.get_or_create(
                username=username,
                defaults={
                    "email": f"{username}@company.local",
                    "role": role,
                    "first_name": full_name.split()[1],
                    "last_name": full_name.split()[0],
                    "department_name": dept.name,
                    "can_view_video": can_video,
                    "is_staff": role == UserRole.SYSTEM_ADMIN,
                    "is_superuser": role == UserRole.SYSTEM_ADMIN,
                },
            )
            if u_created:
                user.set_password(password)
                user.save()
                users_created += 1
            users_by_role[role] = user

            emp, e_created = Employee.objects.get_or_create(
                employee_code=emp_code,
                defaults={
                    "full_name": full_name,
                    "position": position,
                    "department": dept,
                    "email": f"{username}@company.local",
                    "phone": f"+9989010000{idx:02d}",
                    "is_active": True,
                },
            )
            if e_created:
                employees_created += 1
            employees_list.append(emp)

        hr_actor = users_by_role[UserRole.HR_MANAGER]
        reception_actor = users_by_role[UserRole.RECEPTION]

        for idx, emp in enumerate(employees_list, start=1):
            pass_num = f"DEMO-PERM-{idx:03d}"
            if not Pass.objects.filter(pass_number=pass_num).exists():
                create_pass(
                    actor=hr_actor,
                    pass_type=Pass.PassType.PERMANENT,
                    pass_number=pass_num,
                    employee=emp,
                    department=emp.department,
                    access_policy=policy_emp,
                    usage_mode=Pass.UsageMode.MULTI_USE,
                    qr_mode=Pass.QRMode.DYNAMIC if idx % 2 == 1 else Pass.QRMode.STATIC,
                    valid_from=now - timedelta(days=10),
                    valid_until=now + timedelta(days=365),
                    comment="Постоянный пропуск сотрудника главной организации (demo)",
                )
                perm_passes_created += 1

        # 4. 4 External Organizations x 10 Visitors each (40 visitors) + 40 Temporary Passes
        orgs_created = 0
        visitors_created = 0
        temp_passes_created = 0
        visitor_seq = 0

        for org_idx, org_spec in enumerate(EXTERNAL_ORGANIZATIONS, start=1):
            org, o_created = Organization.objects.get_or_create(
                code=org_spec["code"],
                defaults={
                    "name": org_spec["name"],
                    "contact_person": org_spec["contact_person"],
                    "phone": org_spec["phone"],
                    "address": org_spec["address"],
                    "is_active": True,
                },
            )
            if o_created:
                orgs_created += 1

            for vis_idx, full_name in enumerate(org_spec["visitors"], start=1):
                visitor_seq += 1
                doc_ref = f"AA***{org_idx}{vis_idx:03d}"
                vis, v_created = Visitor.objects.get_or_create(
                    full_name=full_name,
                    organization_ref=org,
                    defaults={
                        "organization": org.name,
                        "phone": f"+99891{org_idx}00{vis_idx:04d}",
                        "document_reference": doc_ref,
                        "is_active": True,
                    },
                )
                if v_created:
                    visitors_created += 1

                pass_num = f"DEMO-TEMP-{visitor_seq:03d}"
                if not Pass.objects.filter(pass_number=pass_num).exists():
                    host = employees_list[(visitor_seq - 1) % len(employees_list)]
                    usage_mode = Pass.UsageMode.ONE_TIME if vis_idx in {9, 10} else Pass.UsageMode.MULTI_USE
                    qr_mode = Pass.QRMode.DYNAMIC if vis_idx % 2 == 1 else Pass.QRMode.STATIC
                    # Vary expiry windows: 1 expiring soon, 1 expired per org, rest active 14-30 days
                    if vis_idx == 8:
                        v_from = now - timedelta(days=1)
                        v_until = now + timedelta(days=2)
                    elif vis_idx == 10:
                        v_from = now - timedelta(days=15)
                        v_until = now - timedelta(days=1)
                    else:
                        v_from = now - timedelta(hours=2)
                        v_until = now + timedelta(days=14 + vis_idx)

                    create_pass(
                        actor=reception_actor,
                        pass_type=Pass.PassType.TEMPORARY,
                        pass_number=pass_num,
                        visitor=vis,
                        host_employee=host,
                        department=host.department,
                        access_policy=policy_vis,
                        visit_purpose=org_spec["purpose"],
                        usage_mode=usage_mode,
                        qr_mode=qr_mode,
                        valid_from=v_from,
                        valid_until=v_until,
                        comment=f"Временный пропуск посетителя {org.name} (demo)",
                    )
                    temp_passes_created += 1

        self.stdout.write(
            self.style.SUCCESS(
                "Seeded EAPMS demo data: "
                f"users+{users_created} (10 roles total), "
                f"employees+{employees_created}, "
                f"permanent_passes+{perm_passes_created}, "
                f"organizations+{orgs_created} (4 total), "
                f"visitors+{visitors_created} (40 total), "
                f"temporary_passes+{temp_passes_created}."
            )
        )
