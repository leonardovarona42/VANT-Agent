import hashlib, importlib.util, json, zipfile
from pathlib import Path
spec = importlib.util.spec_from_file_location(
    "build_tool", Path(__file__).parent.parent / "tools" / "build.py")
bt = importlib.util.module_from_spec(spec); spec.loader.exec_module(bt)

def test_target_os_parity():
    assert bt.target_os("Windows") == "windows"
    assert bt.target_os("Linux") == "linux"

def test_artifact_name_per_os():
    assert "-windows-" in bt.artifact_name("Windows", "1.2.3")
    assert "-linux-" in bt.artifact_name("Linux", "1.2.3")

def test_package_and_checksums(tmp_path):
    z = bt.package(tmp_path, os_name="Windows")
    assert z.exists() and "windows" in z.name
    with zipfile.ZipFile(z) as zz:
        assert "vant/api.py" in zz.namelist()
        info = json.loads(zz.read("BUILD-INFO.json")); assert info["os"] == "windows"
    sums = (tmp_path / "SHA256SUMS").read_text()
    assert hashlib.sha256(z.read_bytes()).hexdigest() in sums
    assert (tmp_path / "sbom.json").exists()
