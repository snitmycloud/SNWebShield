"""ZAP accuracy study on a LOCAL OWASP Juice Shop. Development only.

    python -m app.cli.zap_study

* The target is fixed in this file: Juice Shop on 127.0.0.1:3000, called "localhost". No argument, setting or environment variable
  changes it. Start Juice Shop with backend/tools/juice_loopback.cjs preloaded so that it listens on 127.0.0.1 only.
* It refuses to run in production, refuses when what answers on port 3000 is not Juice Shop, and refuses when it cannot write its
  audit entry.
* ZAP runs exactly as in a product scan: pinned files, passing self-test (firewall rule included), one ZAP at a time, and only through
  the egress proxy. This tool's proxy connects to 127.0.0.1 only and sends the "port 80" of the policy to local port 3000.
* Passive only (spider plus passive rules, GET/HEAD).
* The production code that refuses loopback addresses is not changed: nothing here is reachable from the API or the scan worker.
* The result is saved to docs/accuracy/<date>-juice-shop-zap.json. Alert text is redacted like product evidence.
"""
import asyncio
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

from app.core import environment
from app.core.config import settings
from app.db.session import SessionLocal
from app.services import (egress_proxy, engine_config, engine_zap_baseline, finding as finding_format, netio, zap_findings, zap_lock,
                          zap_selftest)
from app.services import job_engine
from app.services.detect_versions import probe_open_port
from app.services.zap_slot import ZapSlot

HOST, IP, PORT = "localhost", "127.0.0.1", 3000
MARKER = "OWASP Juice Shop"
REPORT_DIR = Path(__file__).resolve().parents[3] / "docs" / "accuracy"


class Refused(RuntimeError):
    pass


def loopback_proxy(*, host: str, ip: str, scan_id: str, log_path=None) -> egress_proxy.EgressProxy:
    """The product's egress proxy, limited to this one local target."""
    if (host, ip) != (HOST, IP):
        raise Refused("the study proxy only serves the local Juice Shop")
    return egress_proxy.EgressProxy(host=HOST, ip=IP, scan_id=scan_id, log_path=log_path,
                                    allow_ip=lambda address: address == IP, port_map={80: PORT})


def raw_alert(alert: dict) -> dict:
    return {"rule": netio.clean_text(str(alert.get("pluginId") or ""), 10), "name": netio.clean_text(alert.get("name") or alert.get("alert") or "", 200),
            "risk": netio.clean_text(alert.get("risk") or "", 20), "confidence": netio.clean_text(alert.get("confidence") or "", 20),
            "method": netio.clean_text(alert.get("method") or "", 10), "path": zap_findings.safe_path(str(alert.get("url") or "")),
            "param": zap_findings.redact(netio.clean_text(alert.get("param") or "", 60)),
            "evidence": zap_findings.redact(netio.clean_text(alert.get("evidence") or "", 200))}


class StudyEngine(engine_zap_baseline.ZapBaselineEngine):
    proxy_factory = staticmethod(loopback_proxy)

    def __init__(self):
        self.raw: list[dict] = []

    async def collect(self, api, domain, rules):
        page = (await api.acall("alert", "view", "alerts", start=0, count=engine_zap_baseline.MAX_ALERTS)).get("alerts")
        self.raw = [raw_alert(a) for a in page if isinstance(a, dict)] if isinstance(page, list) else []
        return await engine_zap_baseline.collect(api, domain, rules)


async def juice_shop_probe():
    """Our own look at the target: it must be Juice Shop. Returned labelled as port 80, which is how ZAP sees it through the proxy."""
    probe = await probe_open_port(IP, PORT, HOST, timeout=30)
    if not probe.web or MARKER not in probe.web.body:
        raise Refused(f"what answers on {IP}:{PORT} is not Juice Shop (is it running?)")
    return probe


async def builtin_findings(probe) -> list:
    """The product's own header, cookie, version and CORS checks on the same answer, to tell duplicates from new findings."""
    cors = await engine_config.cors_probe(IP, PORT, False, HOST, settings.scan_http_request_timeout_seconds)
    probe.port = probe.web.port = 80
    found = engine_config.web_findings(HOST, [probe], datetime.now(UTC))
    if cors is None:
        return found
    return found + engine_config.cors_findings(HOST, 80, cors)


def audit(action: str, detail: dict) -> None:
    with SessionLocal() as db:
        job_engine.event(db, action, detail={"target": f"{IP}:{PORT}", **detail})
        db.commit()


def as_dict(item) -> dict:
    return {"check_id": item.check_id, "title": item.title, "location": item.location, "severity": item.severity,
            "confidence": item.confidence, "sources": item.sources, "evidence": item.evidence}


async def study(report_dir: Path = REPORT_DIR) -> Path:
    probe = await juice_shop_probe()
    zap_lock.verified_install()
    slot = ZapSlot()
    if not await slot.acquire(0, None):
        raise Refused("another ZAP run is going on")
    try:
        check = await zap_selftest.ensure()
        if not check["ok"]:
            raise Refused(f"the ZAP self-test failed: {check['failed']}")
        scan_id = f"study-{uuid4().hex[:12]}"
        audit("zap_study_started", {"study_id": scan_id})      # an audit entry that cannot be written stops the run here
        engine = StudyEngine()
        try:
            ctx = SimpleNamespace(domain=HOST, ip=IP, scan_id=scan_id)
            result = await engine._scan(ctx, [f"http://{HOST}"], None, check)
        except BaseException as error:
            audit("zap_study_finished", {"study_id": scan_id, "result": "error", "error": type(error).__name__})
            raise
        audit("zap_study_finished", {"study_id": scan_id, "result": result.state, "reason": result.detail.get("reason"),
                                     "requests": result.detail.get("requests")})
    finally:
        slot.release()
    ours = await builtin_findings(probe)
    zap_alone, built_in = [as_dict(f) for f in result.findings], [as_dict(f) for f in ours]      # before merging changes them
    merged = zap_findings.reconcile(finding_format.merge(ours + result.findings), {"zap": {"state": result.state}})
    report = {"target": "OWASP Juice Shop (local)", "study_id": scan_id, "run_at": datetime.now(UTC).isoformat(timespec="seconds"),
              "state": result.state, "detail": {k: v for k, v in result.detail.items() if k != "proxy_log"}, "alerts": engine.raw,
              "zap_findings": zap_alone, "builtin_findings": built_in,
              "shown_to_user": [as_dict(f) for f in merged]}
    report_dir.mkdir(parents=True, exist_ok=True)
    path = report_dir / f"{datetime.now(UTC).date().isoformat()}-juice-shop-zap.json"
    path.write_text(json.dumps(report, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def main(argv=None) -> int:
    if environment.refuse_in_production("zap_study"):
        return 3
    if sys.argv[1:] if argv is None else argv:
        print("zap_study takes no arguments: its target is fixed.")
        return 2
    try:
        path = asyncio.run(study())
    except (Refused, zap_lock.LockError) as error:
        print(f"Not run: {error}")
        return 1
    print(f"Report written to {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
