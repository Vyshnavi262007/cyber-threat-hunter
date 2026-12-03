"""Role-based access: viewer (read), analyst (act on alerts/datasets), admin (superuser: live capture, cloud, settings)."""
from rest_framework.permissions import SAFE_METHODS, BasePermission

ROLE_VIEWER, ROLE_ANALYST, ROLE_ADMIN = "viewer", "analyst", "admin"


def role_of(user):
    if not user or not user.is_authenticated:
        return None
    if user.is_superuser:
        return ROLE_ADMIN
    names = set(user.groups.values_list("name", flat=True))
    return ROLE_ANALYST if ROLE_ANALYST in names else ROLE_VIEWER


class RolePermission(BasePermission):
    """Default: authenticated users may read; analysts/admins may write. Views set `required_role` to tighten."""
    message = "Insufficient role for this action."

    def has_permission(self, request, view):
        role = role_of(request.user)
        if role is None:
            return False
        need = getattr(view, "required_role", None)
        if need == ROLE_ADMIN:
            return role == ROLE_ADMIN
        if getattr(view, "read_only_post", False):          # computation-only POST (no stored change)
            return True
        if request.method in SAFE_METHODS and need is None:
            return True
        return role in (ROLE_ANALYST, ROLE_ADMIN)


class AllowAnyRead(BasePermission):
    def has_permission(self, request, view):
        return True
