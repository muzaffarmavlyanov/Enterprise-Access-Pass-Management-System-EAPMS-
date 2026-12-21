"""Root URL configuration for EAPMS."""
from django.contrib import admin
from django.urls import include, path
from drf_spectacular.views import SpectacularAPIView, SpectacularSwaggerView

from config.views import health_view, ready_view

urlpatterns = [
    path("health/", health_view, name="health"),
    path("ready/", ready_view, name="ready"),
    path("admin/", admin.site.urls),
    # OpenAPI 3 / Swagger
    path("api/schema/", SpectacularAPIView.as_view(), name="api-schema"),
    path("api/docs/", SpectacularSwaggerView.as_view(url_name="api-schema"), name="api-docs"),
    # Versioned REST API v1
    path("api/v1/", include("config.api_urls")),
    # Web UI routes
    path("accounts/", include("apps.accounts.urls")),
    path("", include("apps.dashboard.urls")),
]
