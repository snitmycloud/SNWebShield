"""Compatibility recordings (docs/COMPATIBILITY.md): each JSON file in compat/recordings is how one kind of website answers. A whole scan runs against it on a
loopback server (no live internet) and the outcome is locked in. The rule for all of them: never a false clean report."""
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services import ip_policy, pacer as pacing
from netfixtures import BackgroundServer
from test_robustness_report import fake_databases, scan_site

RECORDINGS = sorted((Path(__file__).parent / "compat" / "recordings").glob("*.json"))


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def replay(recording):
    """A handler that answers like the recording: by Host header and path; a list of answers is given in order (the last one repeats); {port} is this server."""
    used = {}

    async def handler(reader, writer, server):
        head = await reader.readuntil(b"\r\n\r\n")
        server.requests.append(head)
        lines = head.decode("latin-1").split("\r\n")
        method, path, _ = lines[0].split(" ", 2)
        host = next((line.split(":", 1)[1].strip() for line in lines[1:] if line.lower().startswith("host:")), "")
        pages = recording["hosts"].get(host, recording["pages"])
        answer = pages.get(path, recording["default"])
        if isinstance(answer, list):
            index = used.get((host, path), 0)
            used[(host, path)] = index + (method == "GET")
            answer = answer[min(index, len(answer) - 1)]
        headers = {k: v.replace("{port}", str(server.port)) for k, v in answer["headers"].items()}
        raw = "\r\n".join([f"HTTP/1.0 {answer['status']} X"] + [f"{k}: {v}" for k, v in headers.items()]) + "\r\n\r\n"
        writer.write(raw.encode("latin-1") + (b"" if method == "HEAD" else answer["body"].encode()))
        await writer.drain()
        writer.close()
    return handler


def run_recording(client, monkeypatch, recording):
    fake_databases(monkeypatch)
    waits, resolved = [], []

    async def no_wait(seconds):
        waits.append(seconds)
    monkeypatch.setattr(pacing, "SLEEP", no_wait)

    def resolve(host):
        resolved.append(host)
        if host in recording["private_hosts"]:
            raise ip_policy.Blocked("private_address")
        return ["127.0.0.1"]
    with BackgroundServer(replay(recording)) as server:
        status, body, _, _, _ = scan_site(client, monkeypatch, [server.port], resolve=resolve, domain=recording["domain"])
        requests = list(server.requests)
    return status, body, waits, resolved, requests


def test_there_are_recordings_for_rows_1_to_3():
    rows = {json.loads(p.read_text(encoding="utf-8"))["row"] for p in RECORDINGS}
    assert {1, 2, 3} <= rows and len(RECORDINGS) >= 21


@pytest.mark.parametrize("path", RECORDINGS, ids=lambda p: p.stem)
def test_recording(path, client, monkeypatch):
    recording = json.loads(path.read_text(encoding="utf-8"))
    expect = recording["expect"]
    status, body, waits, resolved, requests = run_recording(client, monkeypatch, recording)
    result = body["scan"]["result"]
    steps = result["steps"]
    assert status == expect["status"], (steps.get("page"), steps.get("exposed"), body["scan"]["message"])
    for name in ("page", "exposed", "wordpress"):
        if name in expect:
            state, reason = expect[name]
            assert steps[name]["state"] == state and (reason is None or steps[name].get("reason") == reason), (name, steps[name])
    kinds = {n["kind"] for n in result["notes"]}
    assert set(expect.get("notes", [])) <= kinds, (expect.get("notes"), result["notes"])
    if "code" in expect:
        assert result["code"] == expect["code"] and "blocked by the site's firewall" in body["scan"]["message"] and "SNwebshield-Scanner/" in body["scan"]["message"]
    if "redirects" in expect:
        assert len(steps["page"]["redirects"]) == expect["redirects"]
    if "page_host" in expect:
        assert steps["page"]["host"] == expect["page_host"]
        assert any(f"Host: {expect['page_host']}".encode() in r and b"/.git/HEAD" in r for r in requests)      # the later checks look at the page visitors see
    if "refused" in expect:
        assert steps["exposed"]["refused"] == expect["refused"] and steps["exposed"]["checked"] + expect["refused"] <= 30
    if expect.get("waited"):
        assert waits and max(waits) <= pacing.MAX_SINGLE_WAIT
    found = {f["check_id"] for f in body["findings"]}
    assert set(expect.get("findings", [])) <= found, found
    for host in expect.get("never_resolved", []):
        assert host not in resolved[1:]
        assert not any(f"Host: {host}".encode() in r for r in requests) or host == recording["domain"]
    # never a false clean report: if we did not see the page, the scan does not say "completed", and no exposed-files step claims all is well
    summary = body["summary"]
    if steps["page"]["state"] == "could_not_check" or steps["ports"]["state"] == "could_not_check":
        assert status == "incomplete" and "not mean your website is safe" in body["scan"]["message"]
        assert summary["score"] is None and summary["grade"] is None and summary["not_scored"]      # no number that could read as a clean report
    else:
        assert isinstance(summary["score"], int) and "not_scored" not in summary
    assert all(b"User-Agent: SNwebshield-Scanner/" in r for r in requests)
    assert all(r.split(b" ", 1)[0] in (b"GET", b"HEAD") for r in requests)


def test_once_the_site_keeps_pushing_back_we_stop_asking(client, monkeypatch):
    recording = json.loads((Path(__file__).parent / "compat" / "recordings" / "row2_rate_limited_everywhere.json").read_text(encoding="utf-8"))
    status, body, waits, _, requests = run_recording(client, monkeypatch, recording)
    gets = [r for r in requests if r.startswith(b"GET ")]
    assert status == "incomplete" and len(gets) <= 10, [r.split(b"\r\n")[0] for r in gets]      # not the 20+ paths of the file check
    assert sum(waits) <= pacing.TOTAL_WAIT_CAP + 10
