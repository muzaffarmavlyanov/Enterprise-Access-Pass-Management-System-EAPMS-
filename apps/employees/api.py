"""REST API for Employees with photo validation and audit logging."""
from rest_framework import serializers, viewsets

from apps.accounts.permissions import CanManageEmployees
from apps.audit.services import log_audit_event
from apps.employees.models import Employee
from apps.passes.storage import validate_uploaded_file


class EmployeeSerializer(serializers.ModelSerializer):
    department_name = serializers.CharField(source="department.name", read_only=True)

    class Meta:
        model = Employee
        fields = [
            "id",
            "full_name",
            "employee_code",
            "position",
            "department",
            "department_name",
            "email",
            "phone",
            "photo",
            "is_active",
            "created_at",
            "updated_at",
        ]
        read_only_fields = ["id", "created_at", "updated_at"]

    def validate_photo(self, value):
        if value:
            validate_uploaded_file(value, allow_pdf=False)
        return value


class EmployeeViewSet(viewsets.ModelViewSet):
    queryset = Employee.objects.select_related("department").all()
    serializer_class = EmployeeSerializer
    permission_classes = [CanManageEmployees]
    filterset_fields = ["department", "is_active"]
    search_fields = ["full_name", "employee_code", "position", "department__name"]
    ordering_fields = ["full_name", "employee_code", "created_at"]

    def perform_create(self, serializer):
        obj = serializer.save()
        log_audit_event(
            actor=self.request.user,
            action="EMPLOYEE_CREATED",
            object_type="Employee",
            object_id=str(obj.pk),
            new_values={"full_name": obj.full_name, "employee_code": obj.employee_code},
            request=self.request,
        )

    def perform_update(self, serializer):
        old_data = {"full_name": serializer.instance.full_name, "is_active": serializer.instance.is_active}
        obj = serializer.save()
        log_audit_event(
            actor=self.request.user,
            action="EMPLOYEE_UPDATED",
            object_type="Employee",
            object_id=str(obj.pk),
            old_values=old_data,
            new_values={"full_name": obj.full_name, "is_active": obj.is_active},
            request=self.request,
        )

    def perform_destroy(self, instance):
        obj_id = str(instance.pk)
        old_data = {"full_name": instance.full_name, "employee_code": instance.employee_code}
        instance.delete()
        log_audit_event(
            actor=self.request.user,
            action="EMPLOYEE_DELETED",
            object_type="Employee",
            object_id=obj_id,
            old_values=old_data,
            request=self.request,
        )
