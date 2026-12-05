"""A slow server must not turn a good certificate into "could not check" at the first short timeout (seen on a live scan, 5 Dec 2026)."""
import asyncio
import ssl

import pytest

from app.services import netio, probe_tls


class Writer:
    def close(self):
        pass

    async def wait_closed(self):
        pass


@pytest.fixture(autouse=True)
def no_pause(monkeypatch):
    monkeypatch.setattr(probe_tls, "TRUST_RETRY_PAUSE_SECONDS", 0)


def server(monkeypatch, behave):
    waits = []

    async def open_connection(ip, port, *, tls=False, server_name=None, timeout=1.5, ssl_context=None):
        waits.append(timeout)
        assert ip == "93.184.216.34" and server_name == "slow.example.com" and ssl_context.verify_mode == ssl.CERT_REQUIRED
        behave(timeout)
        return None, Writer()

    monkeypatch.setattr(netio, "open_connection", open_connection)
    return waits


def check():
    return asyncio.run(probe_tls.trust_with_retry("93.184.216.34", 443, "slow.example.com", timeout=2.0))


@pytest.mark.parametrize("slow", [asyncio.TimeoutError, ConnectionAbortedError])
def test_a_slow_server_is_given_a_longer_second_try(monkeypatch, slow):
    def behave(timeout):
        if timeout < 5:
            raise slow()

    waits = server(monkeypatch, behave)
    assert check()["state"] == "trusted" and waits == [2.0, 8.0]


@pytest.mark.parametrize("error, reason", [(asyncio.TimeoutError(), "timed_out"), (ConnectionResetError(), "connection_failed"), (ssl.SSLError(), "tls_error")])
def test_when_both_tries_fail_it_stays_could_not_check_with_the_cause(monkeypatch, error, reason):
    def behave(timeout):
        raise error

    waits = server(monkeypatch, behave)
    result = check()
    assert result["state"] == "could_not_check" and result["reason"].startswith(reason) and len(waits) == 2


def test_a_bad_certificate_is_reported_at_once_and_never_retried(monkeypatch):
    def behave(timeout):
        raise ssl.SSLCertVerificationError()

    waits = server(monkeypatch, behave)
    assert check()["state"] == "untrusted" and len(waits) == 1
