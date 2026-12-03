"""Safe error responses: never leak stack traces, file paths or secrets to API clients."""
import logging

from rest_framework.response import Response
from rest_framework.views import exception_handler

log = logging.getLogger("hunter.errors")


def safe_exception_handler(exc, context):
    resp = exception_handler(exc, context)
    if resp is not None:
        if isinstance(resp.data, dict) and "detail" in resp.data and len(resp.data) == 1:
            resp.data = {"error": str(resp.data["detail"])}
        return resp
    log.exception("Unhandled API error in %s", context.get("view").__class__.__name__)
    return Response({"error": "Internal server error. See backend logs."}, status=500)
