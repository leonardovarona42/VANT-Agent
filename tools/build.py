#!/usr/bin/env python3
"""Multiplatform VANT-Agent builder (replaces PowerShell build scripts).

Single entry point for Windows and Linux:
  python tools/build.py test
  python tools/build.py package [--out dist]
  python tools/build.py build [--out dist]   # PyInstaller if available
  python tools/build.py checksums [--out dist]
  python tools/build.py sbom [--out dist]
No PowerShell or POSIX shell is required for the main flow.
"""
import argparse, hashlib, json, os, platform, shutil, subprocess, sys, zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

def target_os(name=None):
    n = (name or platform.system()).lower()
    if n.startswith("win"): return "windows"
    if n.startswith("lin"): return "linux"
    return n

def artifact_name(os_name=None, version="1.1.0"):
    return f"vant-agent-{version}-{target_os(os_name)}-{platform.machine().lower() or 'unknown'}"

def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""): h.update(chunk)
    return h.hexdigest()

def write_checksums(out: Path):
    out.mkdir(parents=True, exist_ok=True)
    lines = [f"{sha256_file(p)}  {p.name}" for p in sorted(out.iterdir())
             if p.is_file() and p.name != "SHA256SUMS"]
    (out / "SHA256SUMS").write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return lines

def write_sbom(out: Path):
    out.mkdir(parents=True, exist_ok=True)
    req = ROOT / "requirements.txt"
    deps = [l.strip() for l in req.read_text(encoding="utf-8").splitlines()
            if l.strip() and not l.strip().startswith("#")] if req.exists() else []
    sbom = {"bomFormat": "CycloneDX-lite", "component": "vant-agent",
            "os": target_os(), "python": platform.python_version(),
            "dependencies": deps}
    p = out / "sbom.json"; p.write_text(json.dumps(sbom, indent=2), encoding="utf-8")
    return p

def package(out: Path, os_name=None):
    """Portable zipapp-style source package; identical layout on Win/Linux."""
    out.mkdir(parents=True, exist_ok=True)
    name = artifact_name(os_name)
    zpath = out / f"{name}.zip"
    include = ["vant", "agent.py", "run.py", "requirements.txt", "config.example.yaml", "README.md"]
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
        for item in include:
            p = ROOT / item
            if p.is_dir():
                for f in sorted(p.rglob("*")):
                    if f.is_file() and "__pycache__" not in f.parts:
                        z.write(f, f.relative_to(ROOT).as_posix())
            elif p.exists():
                z.write(p, p.name)
        z.writestr("BUILD-INFO.json", json.dumps(
            {"os": target_os(os_name), "python": platform.python_version()}, indent=2))
    write_sbom(out); write_checksums(out)
    return zpath

def build_binary(out: Path):
    """PyInstaller binary when available; honest degradation otherwise."""
    if shutil.which("pyinstaller") is None and _no_module("PyInstaller"):
        print("PyInstaller not available: producing portable package instead "
              "(install pyinstaller for a native binary).", file=sys.stderr)
        return package(out)
    out.mkdir(parents=True, exist_ok=True)
    sep = ";" if target_os() == "windows" else ":"
    cmd = [sys.executable, "-m", "PyInstaller", "--onefile", "--name", "vant-agent",
           "--distpath", str(out), "--workpath", str(out / "_work"),
           "--specpath", str(out), str(ROOT / "run.py")]
    subprocess.run(cmd, check=True, cwd=ROOT)
    write_sbom(out); write_checksums(out)
    return out / ("vant-agent.exe" if target_os() == "windows" else "vant-agent")

def _no_module(name):
    import importlib.util
    return importlib.util.find_spec(name) is None

def run_tests():
    return subprocess.run([sys.executable, "-m", "pytest", "tests", "-q"], cwd=ROOT).returncode

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("command", choices=["test", "package", "build", "checksums", "sbom"])
    ap.add_argument("--out", default="dist")
    a = ap.parse_args(argv)
    out = (ROOT / a.out) if not Path(a.out).is_absolute() else Path(a.out)
    if a.command == "test": return run_tests()
    if a.command == "package": print(package(out))
    elif a.command == "build": print(build_binary(out))
    elif a.command == "checksums": print("\n".join(write_checksums(out)))
    elif a.command == "sbom": print(write_sbom(out))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
