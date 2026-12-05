"""The page and the API are different origins, so the browser asks first. Every method any route uses must be allowed there."""
from fastapi.testclient import TestClient

from app.core.config import settings
from app.main import app


def preflight(origin, method):
    return TestClient(app).options("/api/v1/branding", headers={"Origin": origin, "Access-Control-Request-Method": method,
                                                                "Access-Control-Request-Headers": "x-csrf-token,content-type"})


def test_every_method_a_route_uses_passes_the_browsers_preflight():
    used = {method.upper() for methods in app.openapi()["paths"].values() for method in methods}
    assert "DELETE" in used
    for method in used:
        assert preflight(settings.cors_origin_list[0], method).status_code == 200, method


def test_another_origin_is_still_refused():
    refused = preflight("https://evil.example.com", "DELETE")
    assert refused.status_code == 400 and "access-control-allow-origin" not in refused.headers
