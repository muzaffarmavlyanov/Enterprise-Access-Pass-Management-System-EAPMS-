"""REST API for External Organizations and Visitors with photo validation and audit logging."""
from django.db.models import Count
from rest_framework import serializers, viewsets

from apps.accounts.permissions import CanManageOrganizations, CanManageVisitors
from apps.audit.services import log_audit_event
from apps.passes.storage import validate_uploaded_file
from apps.visitors.models import Organization, Visitor


class OrganizationSerializer(serializers.ModelSerializer):
    visitors_count = serializers.SerializerMethodField()

    class Meta:
        model = Organization
        fields = [
            "id",
            "name",
            "code",
            "contact_person",
            "phone",
            "address",
            "is_active",
            "visitors_count",
            "created_at",
            "updated_at",
        ]
        read_only_fields = ["id", "visitors_count", "created_at", "updated_at"]

    def get_visitors_count(self, obj) -> int:
        annotated = getattr(obj, "visitors_count_ann", None)
        if annotated is not None:
            return int(annotated)
        return obj.visitors.count()


class OrganizationViewSet(viewsets.ModelViewSet):
    queryset = Organization.objects.annotate(visitors_count_ann=Count("visitors")).order_by("name")
    serializer_class = OrganizationSerializer
    permission_classes = [CanManageOrganizations]
    filterset_fields = ["is_active"]
    search_fields = ["name", "code", "contact_person", "phone"]
    ordering_fields = ["name", "code", "created_at"]

    def perform_create(self, serializer):
        obj = serializer.save()
        log_audit_event(
            actor=self.request.user,
            action="ORGANIZATION_CREATED",
            object_type="Organization",
            object_id=str(obj.pk),
            new_values={"name": obj.name, "code": obj.code},
            request=self.request,
        )

    def perform_update(self, serializer):
        old_data = {"name": serializer.instance.name, "is_active": serializer.instance.is_active}
        obj = serializer.save()
        log_audit_event(
            actor=self.request.user,
            action="ORGANIZATION_UPDATED",
            object_type="Organization",
            object_id=str(obj.pk),
            old_values=old_data,
            new_values={"name": obj.name, "is_active": obj.is_active},
            request=self.request,
        )

    def perform_destroy(self, instance):
        obj_id = str(instance.pk)
        old_data = {"name": instance.name, "code": instance.code}
        instance.delete()
        log_audit_event(
            actor=self.request.user,
            action="ORGANIZATION_DELETED",
            object_type="Organization",
            object_id=obj_id,
            old_values=old_data,
            request=self.request,
        )


class VisitorSerializer(serializers.ModelSerializer):
    organization_ref_name = serializers.CharField(source="organization_ref.name", read_only=True, default="")

    class Meta:
        model = Visitor
        fields = [
            "id",
            "full_name",
            "organization_ref",
            "organization_ref_name",
            "organization",
            "phone",
            "document_reference",
            "photo",
            "is_active",
            "created_at",
            "updated_at",
        ]
        read_only_fields = ["id", "organization_ref_name", "created_at", "updated_at"]

    def validate(self, attrs):
        if not attrs.get("organization_ref") and not attrs.get("organization"):
            if not self.instance or (not self.instance.organization_ref_id and not self.instance.organization):
                raise serializers.ValidationError({"organization": "Укажите организацию или выберите из справочника."})
        return attrs

    def validate_photo(self, value):
        if value:
            validate_uploaded_file(value, allow_pdf=False)
        return value


class VisitorViewSet(viewsets.ModelViewSet):
    queryset = Visitor.objects.select_related("organization_ref").all()
    serializer_class = VisitorSerializer
    permission_classes = [CanManageVisitors]
    filterset_fields = ["is_active", "organization_ref"]
    search_fields = ["full_name", "organization", "organization_ref__name", "phone"]
    ordering_fields = ["full_name", "organization", "created_at"]

    def perform_create(self, serializer):
        obj = serializer.save()
        log_audit_event(
            actor=self.request.user,
            action="VISITOR_CREATED",
            object_type="Visitor",
            object_id=str(obj.pk),
            new_values={"full_name": obj.full_name, "organization": obj.organization},
            request=self.request,
        )

    def perform_update(self, serializer):
        old_data = {"full_name": serializer.instance.full_name, "organization": serializer.instance.organization}
        obj = serializer.save()
        log_audit_event(
            actor=self.request.user,
            action="VISITOR_UPDATED",
            object_type="Visitor",
            object_id=str(obj.pk),
            old_values=old_data,
            new_values={"full_name": obj.full_name, "organization": obj.organization},
            request=self.request,
        )

    def perform_destroy(self, instance):
        obj_id = str(instance.pk)
        old_data = {"full_name": instance.full_name, "organization": instance.organization}
        instance.delete()
        log_audit_event(
            actor=self.request.user,
            action="VISITOR_DELETED",
            object_type="Visitor",
            object_id=obj_id,
            old_values=old_data,
            request=self.request,
        )
