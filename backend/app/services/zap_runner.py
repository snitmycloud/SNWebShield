"""Starts the pinned ZAP as a short-lived headless daemon and talks to its REST API. One daemon per run, never left running.

* No shell: a fixed argument list. ZAP runs only on its own pinned Java (zap_lock.verified_install()), never a Java on the PATH.
* Listens on 127.0.0.1 only, on a random free port. A new random API key per run, handed over in a private config file
  that is deleted as soon as the API answers: never on the command line, never logged. Calls without the key are refused.
* `-silent` (no update, news or telemetry calls) and update checks switched off again in the config file; ZAP's home folder is
  a new private folder per run, deleted afterwards. The environment is the same minimal one Nuclei gets: no secrets, no proxy
  variables, no user profile.
* ALL of ZAP's outgoing traffic goes to the per-scan egress proxy (upstream proxy, read back and checked before anything is
  scanned). The operating-system firewall blocks the pinned java.exe's direct access; the self-test proves both.
* Windows: the process is placed in a job object with a hard memory cap, a CPU cap and kill-on-close, so ZAP dies with the job
  even if this worker crashes. `stop()` terminates the job and the process tree. Below-normal priority.
* Every API answer is untrusted data: size-capped, parsed as JSON, never executed.
"""
import asyncio
import http.client
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlencode

from app.core.config import settings
from app.services import netio, nuclei_runner, zap_lock

MAX_API_BYTES = 8 * 1024 * 1024
API_TIMEOUT = 30


class ZapError(Exception):
    """ZAP could not be started, configured or reached. `code` is a short reason safe to store and show."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


# --- Windows job object (memory, CPU, kill-on-close) ----------------------------------------------------------------------
class JobLimits:
    """A Windows job object. Closing it (or `terminate()`) kills every process in it. No-op elsewhere."""

    def __init__(self, memory_mb: int, cpu_count: int):
        self.handle = None
        self.memory_mb, self.cpu_count = memory_mb, cpu_count
        if sys.platform != "win32":
            return
        import ctypes
        from ctypes import wintypes
        self._ctypes, self._wintypes = ctypes, wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateJobObjectW.restype = wintypes.HANDLE
        k32.OpenProcess.restype = wintypes.HANDLE
        self._k32 = k32
        handle = k32.CreateJobObjectW(None, None)
        if not handle:
            raise ZapError("job_create_failed")
        self.handle = handle
        info = self._extended_info()
        info.BasicLimitInformation.LimitFlags = 0x100 | 0x200 | 0x2000   # PROCESS_MEMORY | JOB_MEMORY | KILL_ON_JOB_CLOSE
        info.ProcessMemoryLimit = memory_mb * 1024 * 1024
        info.JobMemoryLimit = memory_mb * 1024 * 1024
        if not k32.SetInformationJobObject(handle, 9, ctypes.byref(info), ctypes.sizeof(info)):
            raise ZapError("job_limit_failed")
        share = max(1, min(100, round(100 * cpu_count / (os.cpu_count() or 1))))
        cpu = self._cpu_info()
        cpu.ControlFlags = 0x1 | 0x4                                       # ENABLE | HARD_CAP
        cpu.CpuRate = share * 100
        if not k32.SetInformationJobObject(handle, 15, ctypes.byref(cpu), ctypes.sizeof(cpu)):
            raise ZapError("job_cpu_limit_failed")

    def _extended_info(self):
        ctypes, wt = self._ctypes, self._wintypes

        class IoCounters(ctypes.Structure):
            _fields_ = [(n, ctypes.c_ulonglong) for n in ("r", "w", "o", "rb", "wb", "ob")]

        class Basic(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong), ("PerJobUserTimeLimit", ctypes.c_longlong),
                        ("LimitFlags", wt.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wt.DWORD),
                        ("Affinity", ctypes.c_size_t), ("PriorityClass", wt.DWORD), ("SchedulingClass", wt.DWORD)]

        class Extended(ctypes.Structure):
            _fields_ = [("BasicLimitInformation", Basic), ("IoInfo", IoCounters), ("ProcessMemoryLimit", ctypes.c_size_t),
                        ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t),
                        ("PeakJobMemoryUsed", ctypes.c_size_t)]
        return Extended()

    def _cpu_info(self):
        ctypes, wt = self._ctypes, self._wintypes

        class Cpu(ctypes.Structure):
            _fields_ = [("ControlFlags", wt.DWORD), ("CpuRate", wt.DWORD)]
        return Cpu()

    def assign(self, pid: int) -> None:
        if self.handle is None:
            return
        process = self._k32.OpenProcess(0x0100 | 0x0001 | 0x0200 | 0x1000, False, pid)   # SET_QUOTA|TERMINATE|SET_INFORMATION|QUERY_LIMITED
        if not process:
            raise ZapError("job_open_process_failed")
        try:
            if not self._k32.AssignProcessToJobObject(self.handle, process):
                raise ZapError("job_assign_failed")
            self._k32.SetPriorityClass(process, 0x4000)                     # BELOW_NORMAL_PRIORITY_CLASS
        finally:
            self._k32.CloseHandle(process)

    def describe(self, pid: int) -> dict:
        """Read the limits back from Windows (the self-test checks them; nothing is assumed)."""
        if self.handle is None:
            return {"enforced": False}
        ctypes, wt = self._ctypes, self._wintypes
        info = self._extended_info()
        self._k32.QueryInformationJobObject(self.handle, 9, ctypes.byref(info), ctypes.sizeof(info), None)
        in_job = wt.BOOL(False)
        process = self._k32.OpenProcess(0x1000, False, pid)
        if process:
            self._k32.IsProcessInJob(process, self.handle, ctypes.byref(in_job))
            self._k32.CloseHandle(process)
        flags = info.BasicLimitInformation.LimitFlags
        return {"enforced": True, "in_job": bool(in_job), "kill_on_close": bool(flags & 0x2000),
                "memory_limit_mb": info.ProcessMemoryLimit // (1024 * 1024), "peak_memory_mb": info.PeakProcessMemoryUsed // (1024 * 1024)}

    def terminate(self) -> None:
        if self.handle is not None:
            self._k32.TerminateJobObject(self.handle, 1)

    def close(self) -> None:
        if self.handle is not None:
            self._k32.CloseHandle(self.handle)     # kill-on-close: anything still in the job dies here
            self.handle = None


# --- the command line and the private config file -------------------------------------------------------------------------
def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def build_command(paths: zap_lock.InstallPaths, home: Path, port: int, config_file: Path, *, heap_mb: int, cpu_count: int) -> list[str]:
    return [str(paths.java), f"-Xmx{heap_mb}m", f"-XX:ActiveProcessorCount={cpu_count}", "-Djava.awt.headless=true",
            "-Djava.net.useSystemProxies=false", "-jar", str(paths.zap_jar), "-daemon", "-silent", "-nostdout",
            "-host", "127.0.0.1", "-port", str(port), "-dir", str(home), "-installdir", str(paths.zap_dir),
            "-configfile", str(config_file)]


def config_lines(api_key: str, proxy_host: str, proxy_port: int) -> list[str]:
    """ZAP settings for one run. Update/news checks off; API key required for every call; upstream proxy = egress proxy."""
    return [f"api.key={api_key}", "api.disablekey=false", "api.incerrordetails=false", "api.nokeyforsafeops=false",
            "api.secure=false", "callhome.tel.enabled=false", "start.checkForUpdates=false", "start.checkAddonUpdates=false", "start.installAddonUpdates=false",
            "start.installScannerRules=false", "start.downloadNewRelease=false", "start.reportReleaseAddons=false",
            "start.reportBetaAddons=false", "start.reportAlphaAddons=false", "database.recoverylog=false",
            "network.connection.httpProxy.enabled=true", f"network.connection.httpProxy.host={proxy_host}",
            f"network.connection.httpProxy.port={proxy_port}", "network.connection.httpProxy.authEnabled=false"]


def minimal_env(workdir: Path) -> dict:
    env = nuclei_runner.minimal_env(workdir)
    env.pop("NO_COLOR", None)
    return env


# --- the API client --------------------------------------------------------------------------------------------------------
class ZapApi:
    def __init__(self, port: int, key: str):
        self.port, self._key = port, key

    def call(self, component: str, kind: str, name: str, *, key: bool = True, timeout: float = API_TIMEOUT,
             max_bytes: int | None = None, **params) -> dict:
        """GET /JSON/<component>/<view|action>/<name>/ on 127.0.0.1. Raises ZapError with a short code; never returns raw text."""
        path = f"/JSON/{component}/{kind}/{name}/"
        if params:
            path += "?" + urlencode({k: str(v) for k, v in params.items()})
        headers = {"Accept": "application/json"}
        if key:
            headers["X-ZAP-API-Key"] = self._key
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        try:
            connection.request("GET", path, headers=headers)
            response = connection.getresponse()
            limit = max_bytes or MAX_API_BYTES
            body = response.read(limit + 1)
        except (OSError, http.client.HTTPException):
            raise ZapError("api_unreachable")
        finally:
            connection.close()
        if len(body) > limit:
            raise ZapError("api_answer_too_large")
        try:
            data = json.loads(body.decode("utf-8", "replace"))
        except ValueError:
            raise ZapError("api_answer_not_json")
        if response.status != 200 or not isinstance(data, dict):
            code = data.get("code") if isinstance(data, dict) else None
            raise ZapError(f"api_refused:{str(code)[:40]}" if code else f"api_status_{response.status}")
        return data

    async def acall(self, *args, **kwargs) -> dict:
        return await asyncio.to_thread(self.call, *args, **kwargs)


# --- one daemon --------------------------------------------------------------------------------------------------------------
class ZapDaemon:
    """`async with ZapDaemon(proxy_url) as zap:` starts a verified ZAP whose upstream proxy is the egress proxy, and always
    kills it and deletes its private folder on the way out (normal end, error, guard stop or cancellation)."""

    def __init__(self, proxy_url: str, guard=None, *, heap_mb: int | None = None, memory_mb: int | None = None,
                 cpu_count: int | None = None, start_seconds: int | None = None, paths: zap_lock.InstallPaths | None = None):
        self.proxy_url, self.guard = proxy_url, guard
        self.heap_mb = heap_mb or settings.zap_heap_mb
        self.memory_mb = memory_mb or settings.zap_memory_limit_mb
        self.cpu_count = cpu_count or settings.zap_cpu_count
        self.start_seconds = start_seconds or settings.zap_start_seconds
        self.paths = paths
        self.process = None
        self.job: JobLimits | None = None
        self.api: ZapApi | None = None
        self.workdir: Path | None = None
        self.version: str | None = None
        self.output_tail = ""
        self._drain: asyncio.Task | None = None

    async def __aenter__(self):
        try:
            await self.start()
        except BaseException:
            await self.stop()
            raise
        return self

    async def __aexit__(self, *exc):
        await self.stop()
        return False

    async def start(self) -> None:
        paths = self.paths or await asyncio.to_thread(zap_lock.verified_install)
        host, _, port_text = self.proxy_url.rpartition("//")[2].partition(":")
        if host != "127.0.0.1" or not port_text.isdigit():
            raise ZapError("proxy_not_local")
        Path(settings.zap_work_dir).mkdir(parents=True, exist_ok=True)
        self.workdir = Path(tempfile.mkdtemp(prefix="run-", dir=str(settings.zap_work_dir)))
        home = self.workdir / "home"
        home.mkdir()
        for sub in ("AppData", "Local", "config", "cache"):
            (self.workdir / sub).mkdir()
        key = secrets.token_hex(24)
        config_file = self.workdir / "run.properties"
        config_file.write_text("\n".join(config_lines(key, host, int(port_text))) + "\n", encoding="utf-8")
        port = free_port()
        self.job = JobLimits(self.memory_mb, self.cpu_count)
        kwargs = {}
        if sys.platform == "win32":
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
        else:
            kwargs["start_new_session"] = True
        command = build_command(paths, home, port, config_file, heap_mb=self.heap_mb, cpu_count=self.cpu_count)
        self.process = await asyncio.create_subprocess_exec(*command, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE,
                                                            stderr=asyncio.subprocess.STDOUT, cwd=str(paths.zap_dir),
                                                            env=minimal_env(self.workdir), **kwargs)
        self.job.assign(self.process.pid)
        self._drain = asyncio.ensure_future(self._drain_output())
        self.api = ZapApi(port, key)
        await self._wait_for_api()
        config_file.unlink(missing_ok=True)      # the key is no longer on disk once ZAP has read it
        await self._check_upstream(host, int(port_text))

    async def _drain_output(self) -> None:
        chunks, total = [], 0
        while True:
            chunk = await self.process.stdout.read(4096)
            if not chunk:
                break
            total += len(chunk)
            chunks.append(chunk)
            while total > 16 * 1024 and len(chunks) > 1:
                total -= len(chunks.pop(0))
        self.output_tail = netio.clean_text(b"".join(chunks)[-2000:], 500)

    async def _wait_for_api(self) -> None:
        deadline = time.monotonic() + self.start_seconds
        while True:
            if self.guard is not None:
                self.guard.check()
            if self.process.returncode is not None:
                raise ZapError("zap_exited_during_start")
            try:
                self.version = str((await self.api.acall("core", "view", "version", timeout=5)).get("version", ""))[:40]
                return
            except ZapError:
                pass
            if time.monotonic() > deadline:
                raise ZapError("zap_start_timed_out")
            await asyncio.sleep(0.5)

    async def _check_upstream(self, host: str, port: int) -> None:
        """Read the upstream proxy back from ZAP. If ZAP does not report exactly our egress proxy, nothing is scanned."""
        try:
            enabled = await self.api.acall("network", "view", "isHttpProxyEnabled")
            proxy = await self.api.acall("network", "view", "getHttpProxy")
            exclusions = await self.api.acall("network", "view", "getHttpProxyExclusions")
        except ZapError:
            raise ZapError("upstream_proxy_unreadable")
        details = proxy.get("getHttpProxy") if isinstance(proxy.get("getHttpProxy"), dict) else {}
        if (str(enabled.get("isHttpProxyEnabled")).lower() != "true" or str(details.get("host")) != host
                or str(details.get("port")) != str(port) or exclusions.get("getHttpProxyExclusions") != []):
            raise ZapError("upstream_proxy_not_set")

    def limits(self) -> dict:
        if self.job is None or self.process is None:
            return {"enforced": False}
        return self.job.describe(self.process.pid)

    async def stop(self) -> None:
        process = self.process
        if process is not None and process.returncode is None:
            if self.job is not None:
                self.job.terminate()
            nuclei_runner.kill_tree(process)
            try:
                await asyncio.wait_for(process.wait(), 10)
            except asyncio.TimeoutError:
                pass
        if self.job is not None:
            self.job.close()
        if self._drain is not None:
            self._drain.cancel()
            await asyncio.gather(self._drain, return_exceptions=True)
        if self.workdir is not None:
            for _ in range(10):                 # Windows releases ZAP's file locks a moment after the process ends
                shutil.rmtree(self.workdir, ignore_errors=True)
                if not self.workdir.exists():
                    break
                await asyncio.sleep(0.5)
