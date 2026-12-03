from django.urls import include, path

urlpatterns = [path("api/", include("hunter.urls")), path("api/", include("alerts.urls"))]
