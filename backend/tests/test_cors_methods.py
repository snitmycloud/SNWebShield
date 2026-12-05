"""The page and the API are different origins, so the browser asks first. DELETE is not allowed on purpose, so no route may use it
(webhook, branding and email-change removal once did, and the browser blocked all three; the test client never asks first)."""
from fastapi.testclient import TestClient

from app.core.config import settings
from app.main import app


def test_every_method_a_route_uses_passes_the_browsers_preflight():
    used = {method.upper() for methods in app.openapi()["paths"].values() for method in methods}
    assert used and "DELETE" not in used
    for method in used:
        answer = TestClient(app).options("/api/v1/branding", headers={"Origin": settings.cors_origin_list[0], "Access-Control-Request-Method": method,
                                                                     "Access-Control-Request-Headers": "x-csrf-token,content-type"})
        assert answer.status_code == 200, method
