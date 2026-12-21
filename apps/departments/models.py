"""Department hierarchy model with cyclic-parent prevention."""
import uuid

from django.core.exceptions import ValidationError
from django.db import models
from django.utils.translation import gettext_lazy as _


class Department(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(_("Название подразделения"), max_length=150, unique=True)
    code = models.CharField(_("Код"), max_length=32, unique=True)
    parent = models.ForeignKey(
        "self",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="children",
        verbose_name=_("Вышестоящее подразделение"),
    )
    is_active = models.BooleanField(default=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        verbose_name = _("Подразделение")
        verbose_name_plural = _("Подразделения")
        ordering = ["name"]

    def clean(self) -> None:
        if self.parent_id:
            if self.parent_id == self.pk:
                raise ValidationError({"parent": _("Подразделение не может быть родителем для самого себя.")})
            ancestor = self.parent
            visited = {self.pk}
            while ancestor is not None:
                if ancestor.pk in visited:
                    raise ValidationError({"parent": _("Обнаружена циклическая ссылка в оргструктуре.")})
                visited.add(ancestor.pk)
                ancestor = ancestor.parent

    def save(self, *args, **kwargs):
        self.full_clean()
        super().save(*args, **kwargs)

    @property
    def full_path(self) -> str:
        parts = [self.name]
        cur = self.parent
        seen = {self.pk}
        while cur is not None and cur.pk not in seen:
            parts.append(cur.name)
            seen.add(cur.pk)
            cur = cur.parent
        return " / ".join(reversed(parts))

    def __str__(self) -> str:
        return f"{self.code} — {self.name}"
