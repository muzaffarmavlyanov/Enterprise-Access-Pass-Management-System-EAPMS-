"""REST API for Departments."""
from rest_framework import serializers, viewsets

from apps.accounts.permissions import CanManageEmployees
from apps.audit.services import log_audit_event
from apps.departments.models import Department


class DepartmentSerializer(serializers.ModelSerializer):
    class Meta:
        model = Department
        fields = ["id", "name", "code", "parent", "is_active", "created_at"]
        read_only_fields = ["id", "created_at"]


class DepartmentViewSet(viewsets.ModelViewSet):
    queryset = Department.objects.select_related("parent").all()
    serializer_class = DepartmentSerializer
    permission_classes = [CanManageEmployees]
    filterset_fields = ["is_active", "parent"]
    search_fields = ["name", "code"]
    ordering_fields = ["name", "code", "created_at"]

    def perform_create(self, serializer):
        obj = serializer.save()
        log_audit_event(
            actor=self.request.user,
            action="DEPARTMENT_CREATED",
            object_type="Department",
            object_id=str(obj.pk),
            new_values={"name": obj.name, "code": obj.code},
            request=self.request,
        )
