"""The pinned ZAP + Java install: file-by-file manifest, add-on allow-list, and the installer. No real ZAP or Java is run."""
import hashlib
import importlib.util
import json
import os
import zipfile
from pathlib import Path

import pytest

from app.core.config import settings
from app.services import zap_lock
from app.services.nuclei_lock import platform_key

ALLOWED = ["commonlib", "network", "spider", "pscan", "pscanrules", "alertFilters", "formhandler", "callhome", "database"]


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_tree(root: Path, files: dict) -> None:
    for name, data in files.items():
        path = root.joinpath(*name.split("/"))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


def addon_files():
    return {f"plugin/{a}-release-1.0.0.zap": a.encode() for a in ALLOWED}


ZAP_FILES = {"zap-2.17.1.jar": b"jar", "lib/a.jar": b"lib", "xml/config.xml": b"<x/>", **addon_files()}
JAVA_FILES = {"bin/java.exe": b"java", "lib/modules": b"modules"}


# --- add-on allow-list ----------------------------------------------------------------------------------------------------------
def test_exactly_the_allowed_addons_pass():
    assert zap_lock.addon_problems(ZAP_FILES, ALLOWED) == []


def test_an_addon_outside_the_allow_list_is_refused():
    files = {**ZAP_FILES, "plugin/oast-beta-0.26.0.zap": b"x"}
    assert zap_lock.addon_problems(files, ALLOWED) == ["addon_not_allowed:oast"]


def test_a_missing_duplicate_or_odd_plugin_file_is_refused():
    files = dict(ZAP_FILES)
    del files["plugin/spider-release-1.0.0.zap"]
    files["plugin/network-beta-2.0.0.zap"] = b"second copy"
    files["plugin/readme.txt"] = b"?"
    problems = zap_lock.addon_problems(files, ALLOWED)
    assert "addon_missing:spider" in problems
    assert "addon_more_than_once:network" in problems
    assert any(p.startswith("unexpected_plugin_file:") for p in problems)


# --- trees --------------------------------------------------------------------------------------------------------------------------
def test_tree_manifest_and_verify(tmp_path):
    write_tree(tmp_path / "t", JAVA_FILES)
    expected = {name: sha(data) for name, data in JAVA_FILES.items()}
    assert zap_lock.tree_manifest(tmp_path / "t") == expected
    zap_lock.verify_tree(tmp_path / "t", expected)


@pytest.mark.parametrize("change, code", [
    (lambda root: (root / "extra.dll").write_bytes(b"added"), "file_set_changed"),
    (lambda root: (root / "lib" / "modules").unlink(), "file_set_changed"),
    (lambda root: (root / "bin" / "java.exe").write_bytes(b"tampered"), "hash_mismatch"),
])
def test_an_added_missing_or_changed_file_is_refused(tmp_path, change, code):
    write_tree(tmp_path / "t", JAVA_FILES)
    expected = {name: sha(data) for name, data in JAVA_FILES.items()}
    change(tmp_path / "t")
    with pytest.raises(zap_lock.LockError) as error:
        zap_lock.verify_tree(tmp_path / "t", expected)
    assert error.value.code == code


def test_a_missing_tree_or_empty_pin_is_refused(tmp_path):
    with pytest.raises(zap_lock.LockError) as error:
        zap_lock.verify_tree(tmp_path / "absent", {"a": "b"})
    assert error.value.code == "not_installed"
    with pytest.raises(zap_lock.LockError) as error:
        zap_lock.verify_tree(tmp_path, {})
    assert error.value.code == "not_pinned"


def test_a_link_inside_a_tree_is_refused(tmp_path):
    write_tree(tmp_path / "t", JAVA_FILES)
    try:
        os.symlink(tmp_path / "t" / "bin" / "java.exe", tmp_path / "t" / "link.exe")
    except (OSError, NotImplementedError):
        pytest.skip("this account cannot create symbolic links")
    with pytest.raises(zap_lock.LockError) as error:
        zap_lock.tree_manifest(tmp_path / "t")
    assert error.value.code == "link_in_tree"


# --- verified_install against a fake lock ------------------------------------------------------------------------------------------
@pytest.fixture
def fake_install(tmp_path, monkeypatch):
    key = platform_key()
    lock = {"zap": {"version": "2.17.1", "jar": "zap-2.17.1.jar", "addons": ALLOWED},
            "java_for_zap": {"version": "21.0.13.1+2", "platforms": {key: {"java": "bin/java.exe"}}}}
    manifest = {"zap": {n: sha(d) for n, d in ZAP_FILES.items()}, "java": {key: {n: sha(d) for n, d in JAVA_FILES.items()}}}
    raw = json.dumps(manifest).encode()
    lock["zap"]["manifest_sha256"] = sha(raw)
    manifest_path = tmp_path / "MANIFEST.json"
    manifest_path.write_bytes(raw)
    monkeypatch.setattr(zap_lock, "MANIFEST_PATH", manifest_path)
    monkeypatch.setattr(zap_lock, "_lock", lambda: lock)
    monkeypatch.setattr(settings, "zap_dir", tmp_path / "engines")
    write_tree(tmp_path / "engines" / "zap-2.17.1", ZAP_FILES)
    write_tree(tmp_path / "engines" / "temurin-21.0.13.1_2-jre", JAVA_FILES)
    return tmp_path, lock, manifest_path


def test_a_verified_install_returns_the_pinned_java_and_zap(fake_install):
    tmp_path, _, _ = fake_install
    paths = zap_lock.verified_install()
    assert paths.java == tmp_path / "engines" / "temurin-21.0.13.1_2-jre" / "bin" / "java.exe"
    assert paths.zap_jar == tmp_path / "engines" / "zap-2.17.1" / "zap-2.17.1.jar"


def test_an_extra_addon_dropped_into_the_install_is_refused(fake_install):
    tmp_path, _, _ = fake_install
    (tmp_path / "engines" / "zap-2.17.1" / "plugin" / "oast-beta-0.26.0.zap").write_bytes(b"callbacks")
    with pytest.raises(zap_lock.LockError) as error:
        zap_lock.verified_install()
    assert error.value.code == "zap_file_set_changed"


def test_a_changed_java_is_refused(fake_install):
    tmp_path, _, _ = fake_install
    (tmp_path / "engines" / "temurin-21.0.13.1_2-jre" / "bin" / "java.exe").write_bytes(b"other java")
    with pytest.raises(zap_lock.LockError) as error:
        zap_lock.verified_install()
    assert error.value.code == "java_hash_mismatch"


def test_editing_the_manifest_without_the_lock_pin_is_refused(fake_install):
    _, _, manifest_path = fake_install
    manifest_path.write_bytes(manifest_path.read_bytes().replace(b"}", b" }", 1))
    with pytest.raises(zap_lock.LockError) as error:
        zap_lock.verified_install()
    assert error.value.code == "manifest_changed"


def test_a_manifest_listing_a_forbidden_addon_is_refused_even_if_pinned(fake_install, monkeypatch):
    tmp_path, lock, manifest_path = fake_install
    manifest = json.loads(manifest_path.read_bytes())
    manifest["zap"]["plugin/oast-beta-0.26.0.zap"] = sha(b"x")
    raw = json.dumps(manifest).encode()
    manifest_path.write_bytes(raw)
    lock["zap"]["manifest_sha256"] = sha(raw)
    with pytest.raises(zap_lock.LockError) as error:
        zap_lock.verified_install()
    assert error.value.code == "addon_not_allowed"


def test_an_unpinned_manifest_is_refused(fake_install):
    _, lock, _ = fake_install
    lock["zap"]["manifest_sha256"] = ""
    with pytest.raises(zap_lock.LockError) as error:
        zap_lock.verified_install()
    assert error.value.code == "manifest_not_pinned"


def test_the_real_lock_pins_the_official_downloads_and_the_allow_list():
    lock = json.loads(zap_lock.LOCK_PATH.read_text(encoding="utf-8"))
    assert lock["zap"]["version"] == "2.17.1"
    assert lock["zap"]["url"].startswith("https://github.com/zaproxy/zaproxy/releases/download/v2.17.1/")
    assert len(lock["zap"]["zip_sha256"]) == 64
    assert sorted(lock["zap"]["addons"]) == sorted(ALLOWED)
    java = lock["java_for_zap"]["platforms"]["windows_amd64"]
    assert java["url"].startswith("https://github.com/adoptium/temurin21-binaries/releases/download/")
    assert len(java["zip_sha256"]) == 64


# --- the installer -------------------------------------------------------------------------------------------------------------------
def load_installer():
    spec = importlib.util.spec_from_file_location("install_zap_tool", Path(__file__).resolve().parents[1] / "tools" / "install_zap.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("name", ["ROOT/../x", "ROOT//x", "ROOT/a\\b", "ROOT/c:x", "ROOT/./x", "ROOT/"])
def test_unsafe_archive_paths_are_refused(name):
    tool = load_installer()
    with pytest.raises(tool.Refused):
        tool.safe_relative(name, "ROOT/")


def test_paths_outside_the_root_are_skipped():
    assert load_installer().safe_relative("OTHER/x", "ROOT/") is None


def test_only_zap_files_and_allowed_addons_are_wanted():
    tool = load_installer()
    lock_zap = {"jar": "zap-2.17.1.jar", "addons": ALLOWED}
    assert tool.zap_wanted("zap-2.17.1.jar", lock_zap)
    assert tool.zap_wanted("lib/x.jar", lock_zap)
    assert tool.zap_wanted("plugin/spider-release-0.20.0.zap", lock_zap)
    for name in ("plugin/oast-beta-0.26.0.zap", "plugin/hud-beta-0.19.0.zap", "zap.sh", "zap.bat", "scripts/x.js", "README"):
        assert not tool.zap_wanted(name, lock_zap)


@pytest.fixture
def installer(tmp_path, monkeypatch):
    tool = load_installer()
    key = platform_key()
    zap_zip, java_zip = tmp_path / "zap.zip", tmp_path / "java.zip"
    with zipfile.ZipFile(zap_zip, "w") as bundle:
        for name, data in {**ZAP_FILES, "plugin/oast-beta-0.26.0.zap": b"callbacks", "zap.sh": b"#!", "README": b"r"}.items():
            bundle.writestr("ZAP_2.17.1/" + name, data)
    with zipfile.ZipFile(java_zip, "w") as bundle:
        for name, data in JAVA_FILES.items():
            bundle.writestr("jdk-21.0.13.1+2-jre/" + name, data)
    lock = {"zap": {"version": "2.17.1", "url": "https://github.com/zaproxy/zaproxy/releases/download/v2.17.1/z.zip",
                    "zip_sha256": sha(zap_zip.read_bytes()), "zip_root": "ZAP_2.17.1/", "jar": "zap-2.17.1.jar",
                    "addons": ALLOWED, "manifest_sha256": ""},
            "java_for_zap": {"version": "21.0.13.1+2", "platforms": {key: {
                "url": "https://github.com/adoptium/temurin21-binaries/releases/download/j.zip", "zip_sha256": sha(java_zip.read_bytes()),
                "zip_root": "jdk-21.0.13.1+2-jre/", "java": "bin/java.exe"}}}}
    lock_path = tmp_path / "engines.lock.json"
    lock_path.write_text(json.dumps(lock), encoding="utf-8")
    monkeypatch.setattr(tool, "LOCK_PATH", lock_path)
    monkeypatch.setattr(zap_lock, "_lock", lambda: json.loads(lock_path.read_text(encoding="utf-8")))
    monkeypatch.setattr(zap_lock, "MANIFEST_PATH", tmp_path / "data" / "MANIFEST.json")
    monkeypatch.setattr(settings, "zap_dir", tmp_path / "engines")

    def no_network(*a, **k):
        raise AssertionError("the installer must not download when given local zips")
    monkeypatch.setattr(tool, "download", no_network)
    return tool, tmp_path, zap_zip, java_zip, lock_path


def test_record_then_install_leaves_out_forbidden_addons_and_scripts(installer):
    tool, tmp_path, zap_zip, java_zip, lock_path = installer
    assert tool.main(["--zap-zip", str(zap_zip), "--java-zip", str(java_zip), "--record"]) == 0
    zap_dir = tmp_path / "engines" / "zap-2.17.1"
    assert not (zap_dir / "plugin" / "oast-beta-0.26.0.zap").exists()
    assert not (zap_dir / "zap.sh").exists()
    assert (tmp_path / "engines" / "temurin-21.0.13.1_2-jre" / "bin" / "java.exe").read_bytes() == b"java"
    pinned = json.loads(lock_path.read_text(encoding="utf-8"))["zap"]["manifest_sha256"]
    assert pinned == sha((tmp_path / "data" / "MANIFEST.json").read_bytes())
    # a second, normal install checks against the committed manifest and succeeds
    assert tool.main(["--zap-zip", str(zap_zip), "--java-zip", str(java_zip)]) == 0


def test_a_zip_that_does_not_match_its_pin_is_refused_and_nothing_is_installed(installer):
    tool, tmp_path, zap_zip, java_zip, _ = installer
    with zipfile.ZipFile(zap_zip, "a") as bundle:
        bundle.writestr("ZAP_2.17.1/lib/evil.jar", b"evil")
    assert tool.main(["--zap-zip", str(zap_zip), "--java-zip", str(java_zip), "--record"]) == 1
    assert not (tmp_path / "engines").exists()


def test_without_record_an_unpinned_manifest_is_refused(installer):
    tool, tmp_path, zap_zip, java_zip, _ = installer
    assert tool.main(["--zap-zip", str(zap_zip), "--java-zip", str(java_zip)]) == 1
    assert not (tmp_path / "engines").exists()


def test_downloads_only_from_the_pinned_release_locations():
    tool = load_installer()
    with pytest.raises(tool.Refused):
        tool.download("https://example.com/ZAP_2.17.1_Crossplatform.zip", Path("unused"))
