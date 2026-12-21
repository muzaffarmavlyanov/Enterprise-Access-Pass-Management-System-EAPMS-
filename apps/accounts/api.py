"""REST API for System User Account & Role Management (SYSTEM_ADMIN only)."""
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError as DjangoValidationError
from rest_framework import serializers, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response

from apps.accounts.models import ROLE_PERMISSIONS_MATRIX, User, UserRole
from apps.accounts.permissions import IsSystemAdmin
from apps.audit.services import log_audit_event


class UserAdminSerializer(serializers.ModelSerializer):
    password = serializers.CharField(write_only=True, required=False, min_length=10)
    role_display = serializers.CharField(source="get_role_display", read_only=True)

    class Meta:
        model = User
        fields = [
            "id",
            "username",
            "email",
            "first_name",
            "last_name",
            "role",
            "role_display",
            "department_name",
            "can_view_video",
            "mfa_required_override",
            "is_active",
            "date_joined",
            "last_login",
            "password",
        ]
        read_only_fields = ["id", "date_joined", "last_login"]

    def validate_password(self, value: str) -> str:
        try:
            validate_password(value)
        except DjangoValidationError as exc:
            raise serializers.ValidationError(list(exc.messages))
        return value

    def create(self, validated_data):
        password = validated_data.pop("password", None)
        if not password:
            raise serializers.ValidationError({"password": "Необходимо задать пароль при создании пользователя."})
        user = User(**validated_data)
        user.set_password(password)
        user.save()
        return user

    def update(self, instance, validated_data):
        password = validated_data.pop("password", None)
        for attr, val in validated_data.items():
            setattr(instance, attr, val)
        if password:
            instance.set_password(password)
        instance.save()
        return instance


class UserViewSet(viewsets.ModelViewSet):
    queryset = User.objects.all().order_by("username")
    serializer_class = UserAdminSerializer
    permission_classes = [IsSystemAdmin]
    filterset_fields = ["role", "is_active", "can_view_video"]
    search_fields = ["username", "email", "first_name", "last_name", "department_name"]
    ordering_fields = ["username", "role", "date_joined"]

    def perform_create(self, serializer):
        user = serializer.save()
        log_audit_event(
            actor=self.request.user,
            action="USER_CREATED",
            object_type="User",
            object_id=str(user.pk),
            new_values={"username": user.username, "role": user.role, "is_active": user.is_active},
            result="SUCCESS",
            description=f"Создан пользователь {user.username} ({user.role})",
            request=self.request,
        )

    def perform_update(self, serializer):
        target = serializer.instance
        new_active = serializer.validated_data.get("is_active", target.is_active)
        new_role = serializer.validated_data.get("role", target.role)
        if target.pk == self.request.user.pk:
            if not new_active:
                raise ValidationError({"is_active": "Нельзя деактивировать собственную учётную запись администратора."})
            if new_role != UserRole.SYSTEM_ADMIN:
                raise ValidationError({"role": "Нельзя понизить собственную роль SYSTEM_ADMIN."})

        old_values = {"role": target.role, "is_active": target.is_active, "can_view_video": target.can_view_video}
        user = serializer.save()
        log_audit_event(
            actor=self.request.user,
            action="USER_UPDATED",
            object_type="User",
            object_id=str(user.pk),
            old_values=old_values,
            new_values={"role": user.role, "is_active": user.is_active, "can_view_video": user.can_view_video},
            result="SUCCESS",
            description=f"Обновлён пользователь {user.username}",
            request=self.request,
        )

    @action(detail=True, methods=["post"], url_path="reset-password")
    def reset_password(self, request, pk=None):
        target = self.get_object()
        new_password = request.data.get("password", "")
        try:
            validate_password(new_password, user=target)
        except DjangoValidationError as exc:
            raise ValidationError({"password": list(exc.messages)})
        target.set_password(new_password)
        target.save(update_fields=["password"])
        log_audit_event(
            actor=request.user,
            action="USER_PASSWORD_RESET",
            object_type="User",
            object_id=str(target.pk),
            new_values={"password": new_password},  # automatically redacted by audit service
            result="SUCCESS",
            description=f"Сброшен пароль пользователя {target.username}",
            request=request,
        )
        return Response({"detail": "Пароль успешно обновлён."}, status=status.HTTP_200_OK)

    @action(detail=False, methods=["get"], url_path="roles")
    def roles(self, request):
        return Response(ROLE_PERMISSIONS_MATRIX)
