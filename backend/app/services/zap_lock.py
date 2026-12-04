"""The pinned ZAP install and its own pinned Java: where they live, what they must contain, and how to check them.

`app/data/engines.lock.json` pins the ZAP release zip and the Eclipse Temurin JRE zip (SHA-256 of each download), the
add-on allow-list, and the SHA-256 of `app/data/zap/MANIFEST.json`. The manifest lists EVERY installed file of both trees
with its SHA-256. The installer (`tools/install_zap.py`) installs only what matches; the engine re-hashes both trees before
EVERY run and refuses on any added, missing or changed file, any add-on outside the allow-list, or any link inside a tree.
ZAP runs only on this Java, never on a Java found on the PATH.
"""
import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

from app.core.config import settings
from app.services.nuclei_lock import LOCK_PATH, LockError, platform_key, sha256_file

MANIFEST_PATH = Path(__file__).resolve().parent.parent / "data" / "zap" / "MANIFEST.json"
ADDON_FILE = re.compile(r"^plugin/([A-Za-z][A-Za-z0-9]*)-(release|beta|alpha)-[0-9][0-9.]*\.zap$")

__all__ = ["LockError", "InstallPaths", "load_zap", "load_java", "zap_install_dir", "java_install_dir", "java_path",
           "tree_manifest", "verify_tree", "addon_problems", "load_manifest", "verified_install"]


@dataclass(frozen=True)
class InstallPaths:
    java: Path        # the pinned java.exe (the program the firewall rule blocks)
    zap_dir: Path     # the ZAP install folder (ZAP's own files plus ONLY the allowed add-ons)
    zap_jar: Path


def _lock() -> dict:
    return json.loads(LOCK_PATH.read_text(encoding="utf-8"))


def load_zap(lock: dict | None = None) -> dict:
    return (lock or _lock())["zap"]


def load_java(lock: dict | None = None) -> dict:
    return (lock or _lock())["java_for_zap"]


def zap_install_dir(lock: dict | None = None) -> Path:
    return Path(settings.zap_dir) / f"zap-{load_zap(lock)['version']}"


def java_install_dir(lock: dict | None = None) -> Path:
    version = load_java(lock)["version"].replace("+", "_")
    return Path(settings.zap_dir) / f"temurin-{version}-jre"


def java_path(lock: dict | None = None) -> Path:
    entry = load_java(lock)["platforms"][platform_key()]
    return java_install_dir(lock) / entry["java"]


def tree_manifest(directory: Path) -> dict:
    """{relative posix path: sha256} for every file. A link or junction anywhere in the tree is refused (it could point outside)."""
    directory = Path(directory)
    if not directory.is_dir() or directory.is_symlink() or os.path.isjunction(directory):
        raise LockError("not_installed")
    result: dict = {}
    for root, dirs, files in os.walk(directory, followlinks=False):
        for name in list(dirs):
            path = Path(root) / name
            if path.is_symlink() or os.path.isjunction(path):
                raise LockError("link_in_tree")
        for name in files:
            path = Path(root) / name
            if path.is_symlink():
                raise LockError("link_in_tree")
            result[path.relative_to(directory).as_posix()] = sha256_file(path)
    return result


def verify_tree(directory: Path, expected: dict) -> None:
    if not expected:
        raise LockError("not_pinned")
    present = tree_manifest(directory)
    if set(present) != set(expected):
        raise LockError("file_set_changed")
    for name, digest in expected.items():
        if present[name] != digest:
            raise LockError("hash_mismatch")


def addon_problems(zap_files, allowed: list[str]) -> list[str]:
    """Every add-on in the ZAP tree must be on the allow-list, and every allowed add-on must be there exactly once."""
    problems, seen = [], {}
    for name in zap_files:
        if not name.startswith("plugin/"):
            continue
        match = ADDON_FILE.match(name)
        if match is None:
            problems.append(f"unexpected_plugin_file:{name[:80]}")
            continue
        seen[match.group(1)] = seen.get(match.group(1), 0) + 1
    for addon, count in seen.items():
        if addon not in allowed:
            problems.append(f"addon_not_allowed:{addon}")
        elif count != 1:
            problems.append(f"addon_more_than_once:{addon}")
    problems += [f"addon_missing:{a}" for a in allowed if a not in seen]
    return problems


def load_manifest(lock: dict | None = None) -> dict:
    """The committed manifest, but only if its SHA-256 equals the pin in the lock file (editing one without the other is refused)."""
    pinned = load_zap(lock).get("manifest_sha256")
    if not pinned:
        raise LockError("manifest_not_pinned")
    try:
        raw = MANIFEST_PATH.read_bytes()
    except OSError:
        raise LockError("manifest_missing")
    if hashlib.sha256(raw).hexdigest() != pinned:
        raise LockError("manifest_changed")
    try:
        return json.loads(raw.decode("utf-8"))
    except ValueError:
        raise LockError("manifest_unreadable")


def verified_install() -> InstallPaths:
    """Both trees exactly as pinned, or LockError. Called before every ZAP run and by the self-test."""
    lock = _lock()
    key = platform_key()
    java_entry = load_java(lock)["platforms"].get(key)
    if not java_entry:
        raise LockError("unsupported_platform")
    manifest = load_manifest(lock)
    zap_files = manifest.get("zap") or {}
    java_files = (manifest.get("java") or {}).get(key) or {}
    if addon_problems(zap_files, load_zap(lock)["addons"]):
        raise LockError("addon_not_allowed")
    try:
        verify_tree(java_install_dir(lock), java_files)
    except LockError as error:
        raise LockError(f"java_{error.code}")
    try:
        verify_tree(zap_install_dir(lock), zap_files)
    except LockError as error:
        raise LockError(f"zap_{error.code}")
    zap_dir = zap_install_dir(lock)
    return InstallPaths(java=java_path(lock), zap_dir=zap_dir, zap_jar=zap_dir / load_zap(lock)["jar"])
