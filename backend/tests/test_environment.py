"""ENVIRONMENT=development|production: dev-only tools refuse, lab mode is refused, debug output is off, cookies are secure-only."""
import logging

import pytest
from fastapi import FastAPI, Response
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.cli import benchmark, cve_audit, import_ground_truth, razorpay_check
from app.core import environment
from app.core.config import Settings, settings
from app.core.headers import SecurityHeadersMiddleware
from app.main import create_app


@pytest.fixture
def production(monkeypatch):
    monkeypatch.setattr(settings, "environment", "production")


# ---- the setting -----------------------------------------------------------------------------------------------------------------------------

def test_the_default_is_development(monkeypatch):
    monkeypatch.delenv("ENVIRONMENT", raising=False)
    assert Settings(_env_file=None).environment == "development"
    assert settings.environment == "development" and not environment.is_production()


@pytest.mark.parametrize("raw,expected", [("production", "production"), (" Production ", "production"), ("DEVELOPMENT", "development"), ("development", "development")])
def test_the_value_is_read_from_the_environment_variable_and_tidied(monkeypatch, raw, expected):
    monkeypatch.setenv("ENVIRONMENT", raw)
    assert Settings(_env_file=None).environment == expected


@pytest.mark.parametrize("bad", ["staging", "prod", "", "true", "0", "testing"])
def test_any_other_value_stops_the_start_up_instead_of_guessing(monkeypatch, bad):
    monkeypatch.setenv("ENVIRONMENT", bad)
    with pytest.raises(ValidationError):
        Settings(_env_file=None)


# ---- development-only tools ------------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("tool,module", [("benchmark", benchmark), ("cve_audit", cve_audit), ("import_ground_truth", import_ground_truth)])
def test_development_only_tools_refuse_in_production_and_do_nothing(production, monkeypatch, capsys, tmp_path, tool, module):
    import socket
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no network in production refusal")))
    args = {"benchmark": ["--target", "scanme.nmap.org", "--admin-email", "a@b.c"], "cve_audit": ["--scan-id", "x", "--out", str(tmp_path / "x.json")],
            "import_ground_truth": ["--target", "scanme.nmap.org", "--template", "--out-dir", str(tmp_path)]}[tool]
    assert module.main(args) == 3
    assert f"{tool} is a development-only tool and refuses to run when ENVIRONMENT=production." in capsys.readouterr().out
    assert list(tmp_path.iterdir()) == []   # nothing was written


def test_the_same_tools_run_in_development(tmp_path, capsys):
    assert import_ground_truth.main(["--target", "scanme.nmap.org", "--template", "--out-dir", str(tmp_path)]) == 0
    assert (tmp_path / "scanme.nmap.org.json").exists()
    assert benchmark.main(["--target", "example.com", "--admin-email", "a@b.c"]) == 1     # refused for another reason: not an approved test target


def test_tools_needed_in_production_are_not_blocked(production, monkeypatch, capsys):
    monkeypatch.setattr(settings, "razorpay_key_id", "")   # whatever the developer .env holds
    assert razorpay_check.main([]) == 1    # reports "payments are OFF"; it is not refused
    assert "development-only" not in capsys.readouterr().out


def test_lab_mode_is_allowed_only_in_development(monkeypatch):
    assert environment.lab_mode_allowed() is True
    monkeypatch.setattr(settings, "environment", "production")
    assert environment.lab_mode_allowed() is False and environment.debug_output() is False and environment.secure_cookies_only() is True


# ---- debug output ----------------------------------------------------------------------------------------------------------------------------

def test_in_production_there_are_no_api_documentation_pages_and_debug_is_off(production):
    with TestClient(create_app()) as client:
        for path in ("/docs", "/redoc", "/openapi.json"):
            assert client.get(path).status_code == 404
        assert client.get("/api/v1/health").json()["status"] == "ok"   # the product itself works
    assert create_app().debug is False


def test_in_development_the_documentation_pages_exist_and_debug_is_still_off():
    with TestClient(create_app()) as client:
        assert client.get("/openapi.json").status_code == 200 and client.get("/docs").status_code == 200
    assert create_app().debug is False


def test_product_logs_are_quieter_in_production(monkeypatch):
    log = logging.getLogger("snwebshield")
    try:
        monkeypatch.setattr(settings, "environment", "production")
        create_app()
        assert log.level == logging.WARNING
        monkeypatch.setattr(settings, "environment", "development")
        create_app()
        assert log.level == logging.INFO
    finally:
        log.setLevel(logging.NOTSET)


def test_an_unexpected_error_still_gives_a_generic_answer_in_production(production):
    app = create_app()

    @app.get("/boom")
    def boom():
        raise RuntimeError("secret internal detail")
    with TestClient(app, raise_server_exceptions=False) as client:
        response = client.get("/boom")
    assert response.status_code == 500 and "secret internal detail" not in response.text


# ---- cookies ---------------------------------------------------------------------------------------------------------------------------------

def cookie_app(**middleware):
    app = FastAPI()
    app.add_middleware(SecurityHeadersMiddleware, **middleware)

    @app.get("/c")
    def c(response: Response):
        response.set_cookie("a", "1", httponly=True)
        response.set_cookie("b", "2", secure=True, samesite="strict")
        response.set_cookie("c", "3")
        return {}
    return app


def set_cookies(response):
    return [v.decode() for k, v in response.headers.raw if k.lower() == b"set-cookie"]


def test_in_production_every_cookie_is_secure_only_and_none_is_changed_otherwise(production):
    with TestClient(cookie_app()) as client:
        cookies = set_cookies(client.get("/c"))
    assert len(cookies) == 3 and all("Secure" in c for c in cookies)
    assert sum(c.lower().count("secure") for c in cookies) == 3          # the already-secure cookie is not given a second attribute
    assert "HttpOnly" in cookies[0] and "SameSite=strict" in cookies[1]


def test_in_development_cookies_are_left_as_they_are():
    with TestClient(cookie_app()) as client:
        cookies = set_cookies(client.get("/c"))
    assert "Secure" not in cookies[0] and "Secure" not in cookies[2]


def test_the_middleware_can_be_told_explicitly():
    with TestClient(cookie_app(secure_cookies=True)) as client:
        assert all("Secure" in c for c in set_cookies(client.get("/c")))
    with TestClient(cookie_app(secure_cookies=False)) as client:
        assert "Secure" not in set_cookies(client.get("/c"))[0]


def test_the_api_itself_sets_no_cookies_today(production):
    with TestClient(create_app()) as client:
        assert set_cookies(client.get("/api/v1/health")) == []
