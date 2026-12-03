"""Database-token authentication with a configurable maximum token age.

Tokens are still DRF database tokens; this only adds expiry validation and does not
change the token format or weaken protected endpoints.
"""
from datetime import timedelta
from django.conf import settings
from django.utils import timezone
from rest_framework.authentication import TokenAuthentication
from rest_framework.exceptions import AuthenticationFailed
from rest_framework.authtoken.models import Token


class ExpiringTokenAuthentication(TokenAuthentication):
    keyword = "Token"

    def authenticate_credentials(self, key):
        try:
            token = Token.objects.select_related("user").get(key=key)
        except Token.DoesNotExist:
            raise AuthenticationFailed("Invalid authentication token.")
        ttl_hours = max(1, int(getattr(settings, "AUTH_TOKEN_TTL_HOURS", 24)))
        if token.created < timezone.now() - timedelta(hours=ttl_hours):
            token.delete()
            raise AuthenticationFailed("Authentication token expired. Please sign in again.")
        if not token.user.is_active:
            raise AuthenticationFailed("User account is inactive.")
        return (token.user, token)
