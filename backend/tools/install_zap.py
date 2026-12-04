"""Developer/admin tool: install the pinned ZAP and its own pinned Java (Eclipse Temurin JRE), verified by SHA-256.

    python tools/install_zap.py [--zap-zip PATH] [--java-zip PATH] [--record]

* downloads the two pinned zips from GitHub into a NEW EMPTY temporary folder, or takes local copies with --zap-zip /
  --java-zip (the same hash check applies: a local file is trusted no more than a download);
* refuses either zip unless its SHA-256 equals the pin in app/data/engines.lock.json;
* extracts only plain files under the expected top folder, refusing absolute paths, "..", drive letters and links, and from
  ZAP only its own files plus the ALLOWED add-ons (everything else in plugin/ is left out, so it can never be loaded);
* with --record it writes the file-by-file manifest (app/data/zap/MANIFEST.json) and pins the manifest's SHA-256 in the
  lock file (a reviewed, committed change); without it, the extracted files must equal the committed manifest exactly;
* installs into `settings.zap_dir` (outside the repository) and never runs ZAP or Java.
Only the fixed URLs in the lock file are contacted.
"""
import argparse
import hashlib
import json
import shutil
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.core.config import settings  # noqa: E402
from app.services import zap_lock  # noqa: E402
from app.services.nuclei_lock import LOCK_PATH, platform_key, sha256_file  # noqa: E402

ALLOWED_URL_PREFIXES = ("https://github.com/zaproxy/zaproxy/releases/download/",
                        "https://github.com/adoptium/temurin21-binaries/releases/download/")
MAX_ZIP_BYTES = 400 * 1024 * 1024
MAX_FILE_BYTES = 200 * 1024 * 1024
MAX_TOTAL_BYTES = 1024 * 1024 * 1024
ZAP_FOLDERS = ("lib", "db", "xml", "lang", "license")


class Refused(Exception):
    pass


def download(url: str, target: Path) -> None:
    if not url.startswith(ALLOWED_URL_PREFIXES):
        raise Refused("a download URL outside the pinned release locations")
    request = urllib.request.Request(url, headers={"User-Agent": "SNWebShield-installer/1.0"})
    size = 0
    with urllib.request.urlopen(request, timeout=300) as response, open(target, "wb") as out:
        while True:
            chunk = response.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_ZIP_BYTES:
                raise Refused("the download is larger than expected")
            out.write(chunk)


def safe_relative(name: str, root: str) -> str | None:
    """The member's path inside `root`, or None if it lies outside it. Raises Refused for anything unsafe."""
    if not name.startswith(root):
        return None
    rel = name[len(root):]
    if not rel or rel.startswith("/") or "\\" in rel or ":" in rel:
        raise Refused(f"unsafe path in archive: {name[:120]}")
    if any(part in ("", ".", "..") for part in rel.split("/")):   # raw segments: PurePosixPath would hide "./" and "//"
        raise Refused(f"unsafe path in archive: {name[:120]}")
    return rel


def zap_wanted(rel: str, lock_zap: dict) -> bool:
    if rel == lock_zap["jar"]:
        return True
    top = rel.split("/", 1)[0]
    if top in ZAP_FOLDERS:
        return "/" in rel
    if top == "plugin":
        match = zap_lock.ADDON_FILE.match(rel)
        return bool(match) and match.group(1) in lock_zap["addons"]
    return False


def extract(archive: Path, root: str, wanted, destination: Path) -> int:
    destination.mkdir(parents=True)
    count = total = 0
    with zipfile.ZipFile(archive) as bundle:
        for info in bundle.infolist():
            if info.is_dir():
                continue
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                raise Refused(f"link in archive: {info.filename[:120]}")
            rel = safe_relative(info.filename, root)
            if rel is None or not wanted(rel):
                continue
            if info.file_size > MAX_FILE_BYTES:
                raise Refused(f"file larger than expected: {rel[:120]}")
            total += info.file_size
            if total > MAX_TOTAL_BYTES:
                raise Refused("archive content larger than expected")
            target = destination.joinpath(*PurePosixPath(rel).parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with bundle.open(info) as src, open(target, "wb") as dst:
                shutil.copyfileobj(src, dst)
            count += 1
    return count


def fetch(url: str, local: str | None, pinned: str, work: Path, name: str) -> Path:
    if local:
        archive = Path(local)
        print(f"Using local {name}: {archive}")
    else:
        archive = work / f"{name}.zip"
        print(f"Downloading {url}")
        download(url, archive)
    got = sha256_file(archive)
    print(f"{name} zip sha256: {got}")
    if got != pinned:
        raise Refused(f"the {name} zip does not match the pinned SHA-256")
    return archive


def replace_tree(staged: Path, destination: Path) -> None:
    base = Path(settings.zap_dir).resolve()
    if destination.resolve().parent != base:
        raise Refused("install folder is not directly inside ZAP_DIR")
    if destination.exists():
        shutil.rmtree(destination)
    shutil.copytree(staged, destination)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--zap-zip", default=None, help="a local copy of the pinned ZAP zip (still hash-checked)")
    parser.add_argument("--java-zip", default=None, help="a local copy of the pinned Temurin JRE zip (still hash-checked)")
    parser.add_argument("--record", action="store_true", help="write the file-by-file manifest and pin its SHA-256 in the lock file")
    args = parser.parse_args(argv)

    lock_raw = json.loads(LOCK_PATH.read_text(encoding="utf-8"))
    lock_zap, lock_java = lock_raw["zap"], lock_raw["java_for_zap"]
    key = platform_key()
    java_entry = lock_java["platforms"].get(key)
    if not java_entry:
        print(f"REFUSED: no pinned Java for platform {key}.")
        return 1
    work = Path(tempfile.mkdtemp(prefix="snwebshield-zap-install-"))
    try:
        zap_zip = fetch(lock_zap["url"], args.zap_zip, lock_zap["zip_sha256"], work, "zap")
        java_zip = fetch(java_entry["url"], args.java_zip, java_entry["zip_sha256"], work, "java")
        staged_zap, staged_java = work / "zap", work / "java"
        print("ZAP files extracted:", extract(zap_zip, lock_zap["zip_root"], lambda rel: zap_wanted(rel, lock_zap), staged_zap))
        print("Java files extracted:", extract(java_zip, java_entry["zip_root"], lambda rel: True, staged_java))
        if not (staged_java / java_entry["java"]).is_file() or not (staged_zap / lock_zap["jar"]).is_file():
            raise Refused("the archives do not contain the expected java or ZAP program file")
        zap_files = zap_lock.tree_manifest(staged_zap)
        problems = zap_lock.addon_problems(zap_files, lock_zap["addons"])
        if problems:
            raise Refused("add-on allow-list: " + ", ".join(problems))
        java_files = zap_lock.tree_manifest(staged_java)

        if args.record:
            existing = json.loads(zap_lock.MANIFEST_PATH.read_text(encoding="utf-8")) if zap_lock.MANIFEST_PATH.exists() else {}
            java_all = dict(existing.get("java") or {})
            java_all[key] = dict(sorted(java_files.items()))
            manifest = {"_help": "Every installed file of ZAP and of its pinned Java, with its SHA-256. Written by tools/install_zap.py --record; "
                                 "its own SHA-256 is pinned in engines.lock.json. Change only in a reviewed commit.",
                        "zap_version": lock_zap["version"], "java_version": lock_java["version"],
                        "zap": dict(sorted(zap_files.items())), "java": dict(sorted(java_all.items()))}
            raw = (json.dumps(manifest, indent=1) + "\n").encode("utf-8")
            zap_lock.MANIFEST_PATH.parent.mkdir(parents=True, exist_ok=True)
            zap_lock.MANIFEST_PATH.write_bytes(raw)
            lock_zap["manifest_sha256"] = hashlib.sha256(raw).hexdigest()
            LOCK_PATH.write_text(json.dumps(lock_raw, indent=2) + "\n", encoding="utf-8")
            print(f"Recorded {len(zap_files)} ZAP files and {len(java_files)} Java files in {zap_lock.MANIFEST_PATH}")
        else:
            manifest = zap_lock.load_manifest(lock_raw)
            if manifest.get("zap") != zap_files or (manifest.get("java") or {}).get(key) != java_files:
                raise Refused("the extracted files differ from the committed manifest")

        replace_tree(staged_java, zap_lock.java_install_dir(lock_raw))
        replace_tree(staged_zap, zap_lock.zap_install_dir(lock_raw))
        paths = zap_lock.verified_install()
        print("Installed and verified:")
        print("  java:", paths.java)
        print("  zap: ", paths.zap_dir)
        return 0
    except (Refused, zap_lock.LockError) as error:
        print("REFUSED:", getattr(error, "code", None) or error)
        return 1
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
