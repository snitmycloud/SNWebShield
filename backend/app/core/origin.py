"""Origin check (CSRF, second layer): a request that changes something is refused when the browser says it comes from another site.

Pure ASGI middleware. Methods other than GET, HEAD and OPTIONS under /api/ must have an `Origin` from CORS_ORIGINS if they have one at all;
a browser that sends no Origin but marks the request `Sec-Fetch-Site: cross-site` is refused too. Clients that are not browsers send
neither; they still need the CSRF token for anything signed in. The Razorpay webhook is exempt: it is signed by Razorpay and has no session.
"""
import json

from app.core.config import settings

SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
EXEMPT_PATHS = ("/api/v1/billing/webhook",)
REFUSED = {"detail": {"code": "origin_refused", "message": "This request came from a page we do not trust, so it was refused."}}


def allowed(origin: str | None, fetch_site: str | None) -> bool:
    if origin is not None:
        return origin in settings.cors_origin_list
    return fetch_site != "cross-site"


class OriginCheckMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope.get("method") not in SAFE_METHODS and scope.get("path", "").startswith("/api/") \
                and scope.get("path") not in EXEMPT_PATHS:
            headers = {name.lower(): value for name, value in scope.get("headers", [])}
            origin, site = headers.get(b"origin"), headers.get(b"sec-fetch-site")
            if not allowed(origin.decode("latin-1") if origin is not None else None, site.decode("latin-1") if site is not None else None):
                body = json.dumps(REFUSED).encode()
                await send({"type": "http.response.start", "status": 403,
                            "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
                await send({"type": "http.response.body", "body": body})
                return
        await self.app(scope, receive, send)
