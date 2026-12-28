#!/usr/bin/env python3
"""VANT-Agent release tooling: SBOM, checksums, signed update manifests,
reproducible .deb, staged install/update/rollback/uninstall.

Stdlib only (Windows + Linux, Python >= 3.10). Ed25519 is implemented from
RFC 8032 so verification needs no third-party crypto on the endpoint; it is
only ever used on small manifests, never on bulk data. The signing seed must
live in the release HSM/secret store -- never in the repo or the package.
Only the public key ships with the agent (packaging/update-public-key.txt).
"""
from __future__ import annotations

import argparse
import base64
import datetime as _dt
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tarfile
import uuid
import zipfile
from pathlib import Path

PRODUCT = "vant-agent"
MANIFEST_SCHEMA = "vant-update-manifest/1"

# ---------------------------------------------------------------- versions
def parse_version(v: str) -> tuple[int, ...]:
    parts = re.split(r"[.\-+_]", str(v).strip().lstrip("v"))
    out = []
    for p in parts:
        if p == "":
            continue
        if not p.isdigit():
            raise ValueError(f"non-numeric version component in {v!r}")
        out.append(int(p))
    if not out:
        raise ValueError(f"empty version {v!r}")
    return tuple(out)


def version_lt(a: str, b: str) -> bool:
    ta, tb = parse_version(a), parse_version(b)
    n = max(len(ta), len(tb))
    return ta + (0,) * (n - len(ta)) < tb + (0,) * (n - len(tb))


# ---------------------------------------------------------------- Ed25519 (RFC 8032)
_P = 2**255 - 19
_Q = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _sha512(b: bytes) -> bytes:
    return hashlib.sha512(b).digest()


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P)
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_By = (4 * pow(5, _P - 2, _P)) % _P
_Bx = _xrecover(_By)
_B = (_Bx, _By, 1, _Bx * _By % _P)


def _edwards(P, Q):
    # Extended coordinates (X, Y, Z, T), a=-1: no modular inverse per add,
    # so pure-Python verify stays well under a second per manifest.
    x1, y1, z1, t1 = P
    x2, y2, z2, t2 = Q
    a = (y1 - x1) * (y2 - x2) % _P
    b = (y1 + x1) * (y2 + x2) % _P
    c = 2 * _D * t1 * t2 % _P
    d = 2 * z1 * z2 % _P
    e, f, g, h = (b - a) % _P, (d - c) % _P, (d + c) % _P, (b + a) % _P
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _scalarmult(P, e: int):
    Q = (0, 1, 1, 0)
    while e:
        if e & 1:
            Q = _edwards(Q, P)
        P = _edwards(P, P)
        e >>= 1
    return Q


def _encode_int(y: int) -> bytes:
    return y.to_bytes(32, "little")


def _encode_point(P) -> bytes:
    zinv = pow(P[2], _P - 2, _P)
    x, y = P[0] * zinv % _P, P[1] * zinv % _P
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))


def _decode_point(s: bytes):
    if len(s) != 32:
        raise ValueError("bad point length")
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    sign = (s[31] >> 7) & 1
    if y >= _P:
        raise ValueError("point out of range")
    x = _xrecover(y)
    if x & 1 != sign:
        x = _P - x
    return (x, y, 1, x * y % _P)


def _hint(m: bytes) -> int:
    return int.from_bytes(_sha512(m), "little")


def ed25519_public_key(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    h = _sha512(seed)
    a = 2**254 + sum(2**i * ((h[i // 8] >> (i % 8)) & 1) for i in range(3, 254))
    return _encode_point(_scalarmult(_B, a))


def ed25519_sign(seed: bytes, msg: bytes) -> bytes:
    h = _sha512(seed)
    a = 2**254 + sum(2**i * ((h[i // 8] >> (i % 8)) & 1) for i in range(3, 254))
    pk = _encode_point(_scalarmult(_B, a))
    r = _hint(h[32:64] + msg) % _Q
    R = _scalarmult(_B, r)
    S = (r + _hint(_encode_point(R) + pk + msg) * a) % _Q
    return _encode_point(R) + _encode_int(S)


def ed25519_verify(public_key: bytes, msg: bytes, sig: bytes) -> bool:
    if len(public_key) != 32 or len(sig) != 64:
        return False
    try:
        R = _decode_point(sig[:32])
        A = _decode_point(public_key)
    except ValueError:
        return False
    S = int.from_bytes(sig[32:], "little")
    if S >= _Q:
        return False
    h = _hint(sig[:32] + public_key + msg) % _Q
    # [S]B == R + [h]A  (cofactorless, as in RFC 8032 reference)
    lhs = _scalarmult(_B, S)
    rhs = _edwards(R, _scalarmult(A, h))
    return (lhs[0] * rhs[2] - rhs[0] * lhs[2]) % _P == 0 and \
        (lhs[1] * rhs[2] - rhs[1] * lhs[2]) % _P == 0


# ---------------------------------------------------------------- helpers
def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical_json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def epoch() -> int:
    return int(os.environ.get("SOURCE_DATE_EPOCH", "0"))


def iso(ts: int) -> str:
    return _dt.datetime.fromtimestamp(ts, _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_key_file(p: Path) -> bytes:
    """Key files hold base64 (preferred) or hex, one line."""
    text = p.read_text(encoding="utf-8").strip()
    try:
        raw = base64.b64decode(text, validate=True)
    except Exception:
        raw = bytes.fromhex(text)
    if len(raw) != 32:
        raise ValueError(f"{p}: expected 32-byte key, got {len(raw)}")
    return raw


# ---------------------------------------------------------------- SBOM (CycloneDX 1.5)
_REQ_RE = re.compile(r"^([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*(.*)$")


def parse_requirements(text: str) -> list[dict]:
    comps = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = _REQ_RE.match(line)
        if not m:
            continue
        name, _extras, spec = m.group(1), m.group(2), (m.group(3) or "").strip()
        norm = re.sub(r"[-_.]+", "-", name).lower()
        pinned = None
        pm = re.search(r"==\s*([A-Za-z0-9_.!+\-]+)", spec)
        if pm:
            pinned = pm.group(1)
        comp = {
            "type": "library",
            "bom-ref": f"pkg:pypi/{norm}" + (f"@{pinned}" if pinned else ""),
            "name": name,
            "purl": f"pkg:pypi/{norm}" + (f"@{pinned}" if pinned else ""),
            "properties": [{"name": "vant:requirement-spec", "value": spec or "*"}],
        }
        if pinned:
            comp["version"] = pinned
        comps.append(comp)
    return sorted(comps, key=lambda c: c["bom-ref"])


def build_sbom(requirements_text: str, version: str, ts: int | None = None) -> dict:
    comps = parse_requirements(requirements_text)
    serial = uuid.uuid5(uuid.NAMESPACE_URL,
                        PRODUCT + version + canonical_json(comps).decode())
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": iso(epoch() if ts is None else ts),
            "tools": [{"vendor": "VANT", "name": "tools/release.py", "version": "1"}],
            "component": {
                "type": "application",
                "bom-ref": f"pkg:generic/{PRODUCT}@{version}",
                "name": PRODUCT,
                "version": version,
                "purl": f"pkg:generic/{PRODUCT}@{version}",
            },
        },
        "components": comps,
        "dependencies": [{
            "ref": f"pkg:generic/{PRODUCT}@{version}",
            "dependsOn": [c["bom-ref"] for c in comps],
        }],
    }


def validate_sbom(sbom: dict) -> list[str]:
    errs = []
    if sbom.get("bomFormat") != "CycloneDX":
        errs.append("bomFormat != CycloneDX")
    if sbom.get("specVersion") not in ("1.5", "1.6"):
        errs.append("specVersion not 1.5/1.6")
    if not str(sbom.get("serialNumber", "")).startswith("urn:uuid:"):
        errs.append("serialNumber missing")
    meta = sbom.get("metadata") or {}
    if not (meta.get("component") or {}).get("name"):
        errs.append("metadata.component.name missing")
    for c in sbom.get("components", []):
        if not c.get("name") or not c.get("type") or not c.get("purl"):
            errs.append(f"component incomplete: {c!r}")
    return errs


# ---------------------------------------------------------------- checksums (reproducible)
def write_checksums(directory: Path) -> Path:
    directory = Path(directory)
    lines = [f"{sha256_file(p)}  {p.name}"
             for p in sorted(directory.iterdir(), key=lambda x: x.name)
             if p.is_file() and p.name != "SHA256SUMS"]
    out = directory / "SHA256SUMS"
    out.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8", newline="\n")
    return out


def verify_checksums(directory: Path) -> list[str]:
    directory = Path(directory)
    errs = []
    for line in (directory / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, _, name = line.partition("  ")
        p = directory / name.strip()
        if not p.is_file():
            errs.append(f"missing {name}")
        elif sha256_file(p) != digest.strip():
            errs.append(f"sha256 mismatch {name}")
    return errs


# ---------------------------------------------------------------- update manifest
def create_manifest(package: Path, version: str, sequence: int, platform_name: str,
                    arch: str, min_version: str, seed: bytes,
                    issued_ts: int, ttl_days: int = 90) -> dict:
    package = Path(package)
    pub = ed25519_public_key(seed)
    body = {
        "schema": MANIFEST_SCHEMA,
        "product": PRODUCT,
        "version": version,
        "sequence": int(sequence),
        "min_version": min_version,
        "platform": platform_name,
        "arch": arch,
        "package": {"filename": package.name, "sha256": sha256_file(package),
                    "size": package.stat().st_size},
        "issued_at": iso(issued_ts),
        "expires_at": iso(issued_ts + ttl_days * 86400),
        "key_id": hashlib.sha256(pub).hexdigest()[:16],
    }
    sig = ed25519_sign(seed, canonical_json(body))
    return {**body, "signature": base64.b64encode(sig).decode(),
            "algorithm": "Ed25519"}


class UpdateRejected(Exception):
    pass


def verify_manifest(manifest: dict, package: Path, public_key: bytes,
                    current_version: str | None = None,
                    current_sequence: int | None = None,
                    platform_name: str | None = None, arch: str | None = None,
                    now_ts: int | None = None, allow_same: bool = False) -> None:
    """Raise UpdateRejected on any failure. Fail closed, no partial trust."""
    if manifest.get("schema") != MANIFEST_SCHEMA:
        raise UpdateRejected("unknown manifest schema")
    if manifest.get("product") != PRODUCT:
        raise UpdateRejected("manifest for another product")
    if manifest.get("algorithm") != "Ed25519":
        raise UpdateRejected("unsupported signature algorithm")
    if manifest.get("key_id") != hashlib.sha256(public_key).hexdigest()[:16]:
        raise UpdateRejected("manifest signed by unpinned key")
    body = {k: v for k, v in manifest.items() if k not in ("signature", "algorithm")}
    try:
        sig = base64.b64decode(manifest["signature"], validate=True)
    except Exception as exc:
        raise UpdateRejected("signature is not base64") from exc
    if not ed25519_verify(public_key, canonical_json(body), sig):
        raise UpdateRejected("signature verification failed")
    now = int(_dt.datetime.now(_dt.timezone.utc).timestamp()) if now_ts is None else now_ts
    exp = _dt.datetime.strptime(manifest["expires_at"], "%Y-%m-%dT%H:%M:%SZ")
    if now > int(exp.replace(tzinfo=_dt.timezone.utc).timestamp()):
        raise UpdateRejected("manifest expired")
    if platform_name and manifest.get("platform") != platform_name:
        raise UpdateRejected("platform mismatch")
    if arch and manifest.get("arch") != arch:
        raise UpdateRejected("arch mismatch")
    pkg = manifest.get("package") or {}
    package = Path(package)
    if pkg.get("filename") != package.name:
        raise UpdateRejected("package filename mismatch")
    if pkg.get("size") != package.stat().st_size or pkg.get("sha256") != sha256_file(package):
        raise UpdateRejected("package hash/size mismatch")
    version = manifest["version"]
    if version_lt(version, manifest["min_version"]):
        raise UpdateRejected("version below minimum supported")
    if current_version is not None:
        if version_lt(version, current_version):
            raise UpdateRejected("downgrade rejected")
        if not allow_same and not version_lt(current_version, version):
            raise UpdateRejected("same version rejected (use allow_same for reinstall)")
    if current_sequence is not None and int(manifest["sequence"]) <= int(current_sequence):
        raise UpdateRejected("sequence not monotonic (replay/rollback rejected)")


# ---------------------------------------------------------------- reproducible .deb
def _tar_gz(files: list[tuple[str, bytes, int]], ts: int) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=ts) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
            for name, data, mode in sorted(files, key=lambda x: x[0]):
                info = tarfile.TarInfo(name)
                if name.endswith("/"):
                    info.type = tarfile.DIRTYPE
                info.size = len(data)
                info.mtime = ts
                info.uid = info.gid = 0
                info.uname = info.gname = "root"
                info.mode = mode
                tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _ar(members: list[tuple[str, bytes]], ts: int) -> bytes:
    out = io.BytesIO()
    out.write(b"!<arch>\n")
    for name, data in members:
        header = f"{name + '/':<16}{ts:<12}{0:<6}{0:<6}{0o100644:<8}{len(data):<10}`\n"
        out.write(header.encode("ascii"))
        out.write(data)
        if len(data) % 2:
            out.write(b"\n")
    return out.getvalue()


def build_deb(payload_dir: Path, control_text: str, scripts: dict[str, str],
              out_path: Path, ts: int | None = None) -> Path:
    """payload_dir mirrors the target fs (opt/..., etc/..., usr/...).
    Deterministic: sorted entries, uid/gid 0, mtime = SOURCE_DATE_EPOCH."""
    ts = epoch() if ts is None else ts
    payload_dir, out_path = Path(payload_dir), Path(out_path)
    data_files = []
    for p in sorted(payload_dir.rglob("*")):
        if p.is_file():
            rel = "./" + p.relative_to(payload_dir).as_posix()
            mode = 0o755 if os.access(p, os.X_OK) else 0o644
            data_files.append((rel, p.read_bytes(), mode))
    dirs = {"./"}
    for name, _data, _mode in list(data_files):
        parts = name.split("/")[:-1]
        for i in range(2, len(parts) + 1):
            dirs.add("/".join(parts[:i]) + "/")
    data_files += [(d, b"", 0o755) for d in sorted(dirs)]
    control_files = [("./control", control_text.encode(), 0o644)]
    for name, text in sorted(scripts.items()):
        mode = 0o644 if name == "conffiles" else 0o755
        control_files.append((f"./{name}", text.encode(), mode))
    deb = _ar([
        ("debian-binary", b"2.0\n"),
        ("control.tar.gz", _tar_gz(control_files, ts)),
        ("data.tar.gz", _tar_gz(data_files, ts)),
    ], ts)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(deb)
    return out_path


# ---------------------------------------------------------------- staged lifecycle
def _safe_extract_zip(package: Path, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    root = dest.resolve()
    with zipfile.ZipFile(package) as z:
        for info in z.infolist():
            target = (dest / info.filename).resolve()
            if root != target and root not in target.parents:
                raise UpdateRejected(f"zip-slip entry {info.filename!r}")
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(z.read(info.filename))


def _state(root: Path) -> dict:
    p = root / "state.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}


def _save_state(root: Path, state: dict) -> None:
    tmp = root / "state.json.tmp"
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, root / "state.json")


def _point_current(root: Path, version: str | None) -> None:
    (root / "current.txt").write_text((version or "") + "\n", encoding="utf-8")
    link = root / "current"
    try:
        if link.is_symlink() or link.exists():
            if link.is_dir() and not link.is_symlink():
                shutil.rmtree(link)
            else:
                link.unlink()
        if version:
            link.symlink_to(root / "versions" / version, target_is_directory=True)
    except OSError:
        pass  # Windows without privilege: current.txt is the source of truth


def apply_update(root: Path, package: Path, manifest: dict, public_key: bytes,
                 platform_name: str | None = None, arch: str | None = None,
                 now_ts: int | None = None, health_check=None) -> dict:
    """Verify, stage, health-check, atomically switch; roll back on failure.
    Config under root/config is never touched by updates."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    (root / "config").mkdir(exist_ok=True)
    state = _state(root)
    verify_manifest(manifest, package, public_key,
                    current_version=state.get("version"),
                    current_sequence=state.get("sequence"),
                    platform_name=platform_name, arch=arch, now_ts=now_ts,
                    allow_same=state.get("version") is None)
    version = manifest["version"]
    staging = root / "versions" / f".staging-{version}"
    final = root / "versions" / version
    if staging.exists():
        shutil.rmtree(staging)
    _safe_extract_zip(Path(package), staging)
    version_file = staging / "VERSION"
    healthy = version_file.exists() and version_file.read_text().strip() == version
    if healthy and health_check is not None:
        healthy = bool(health_check(staging))
    if not healthy:
        shutil.rmtree(staging, ignore_errors=True)
        # current pointer/state untouched => last known-good keeps running
        raise UpdateRejected(f"health check failed for {version}; rolled back to "
                             f"{state.get('version')}")
    if final.exists():
        shutil.rmtree(final)
    os.replace(staging, final)
    previous = state.get("version")
    _point_current(root, version)
    new_state = {"version": version, "sequence": int(manifest["sequence"]),
                 "previous_version": previous}
    _save_state(root, new_state)
    return new_state


def rollback(root: Path) -> dict:
    root = Path(root)
    state = _state(root)
    prev = state.get("previous_version")
    if not prev or not (root / "versions" / prev).is_dir():
        raise UpdateRejected("no previous version to roll back to")
    _point_current(root, prev)
    # sequence stays at the high-water mark: a rolled-back host must not
    # accept a replay of the bad (or any older) manifest afterwards.
    new_state = {"version": prev, "sequence": state.get("sequence"),
                 "previous_version": state.get("version")}
    _save_state(root, new_state)
    return new_state


def uninstall(root: Path, purge: bool = False) -> None:
    root = Path(root)
    for name in ("versions", "current", "current.txt", "state.json"):
        p = root / name
        if p.is_symlink() or p.is_file():
            p.unlink()
        elif p.is_dir():
            shutil.rmtree(p)
    if purge:
        shutil.rmtree(root / "config", ignore_errors=True)
        if root.exists() and not any(root.iterdir()):
            root.rmdir()


# ---------------------------------------------------------------- CLI
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("sbom"); p.add_argument("--requirements", default="requirements.txt")
    p.add_argument("--version", required=True); p.add_argument("--out", default="dist/sbom.cdx.json")
    p = sub.add_parser("checksums"); p.add_argument("--dir", default="dist")
    p = sub.add_parser("verify-checksums"); p.add_argument("--dir", default="dist")
    p = sub.add_parser("keygen"); p.add_argument("--seed-out", required=True)
    p.add_argument("--public-out", required=True)
    p = sub.add_parser("manifest-create")
    p.add_argument("--package", required=True); p.add_argument("--version", required=True)
    p.add_argument("--sequence", type=int, required=True)
    p.add_argument("--platform", required=True); p.add_argument("--arch", default="amd64")
    p.add_argument("--min-version", required=True); p.add_argument("--seed", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("manifest-verify")
    p.add_argument("--manifest", required=True); p.add_argument("--package", required=True)
    p.add_argument("--public-key", required=True)
    p.add_argument("--current-version"); p.add_argument("--current-sequence", type=int)
    p.add_argument("--platform"); p.add_argument("--arch")
    p = sub.add_parser("build-deb")
    p.add_argument("--payload", required=True); p.add_argument("--control", required=True)
    p.add_argument("--scripts-dir", required=True); p.add_argument("--out", required=True)
    p = sub.add_parser("apply-update")
    p.add_argument("--root", required=True); p.add_argument("--package", required=True)
    p.add_argument("--manifest", required=True); p.add_argument("--public-key", required=True)
    p.add_argument("--platform"); p.add_argument("--arch")
    p = sub.add_parser("rollback"); p.add_argument("--root", required=True)
    p = sub.add_parser("uninstall"); p.add_argument("--root", required=True)
    p.add_argument("--purge", action="store_true")

    a = ap.parse_args(argv)
    try:
        if a.cmd == "sbom":
            sbom = build_sbom(Path(a.requirements).read_text(encoding="utf-8"), a.version)
            errs = validate_sbom(sbom)
            if errs:
                print("invalid SBOM:", errs, file=sys.stderr); return 1
            out = Path(a.out); out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(sbom, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            print(out)
        elif a.cmd == "checksums":
            print(write_checksums(Path(a.dir)))
        elif a.cmd == "verify-checksums":
            errs = verify_checksums(Path(a.dir))
            print("\n".join(errs) if errs else "checksums OK")
            return 1 if errs else 0
        elif a.cmd == "keygen":
            for dest in (a.seed_out, a.public_out):
                if Path(dest).exists():
                    print(f"refusing to overwrite {dest}", file=sys.stderr); return 1
            seed = os.urandom(32)
            Path(a.seed_out).write_text(base64.b64encode(seed).decode() + "\n", encoding="utf-8")
            os.chmod(a.seed_out, 0o600)
            Path(a.public_out).write_text(
                base64.b64encode(ed25519_public_key(seed)).decode() + "\n", encoding="utf-8")
            print("seed written (0600) -- move it to the release secret store; "
                  "ship only the public key")
        elif a.cmd == "manifest-create":
            now = int(_dt.datetime.now(_dt.timezone.utc).timestamp())
            man = create_manifest(Path(a.package), a.version, a.sequence, a.platform,
                                  a.arch, a.min_version, read_key_file(Path(a.seed)), now)
            Path(a.out).write_text(json.dumps(man, indent=2, sort_keys=True) + "\n",
                                   encoding="utf-8")
            print(a.out)
        elif a.cmd == "manifest-verify":
            verify_manifest(json.loads(Path(a.manifest).read_text(encoding="utf-8")),
                            Path(a.package), read_key_file(Path(a.public_key)),
                            current_version=a.current_version,
                            current_sequence=a.current_sequence,
                            platform_name=a.platform, arch=a.arch)
            print("manifest OK")
        elif a.cmd == "build-deb":
            scripts = {p.name: p.read_text(encoding="utf-8")
                       for p in sorted(Path(a.scripts_dir).iterdir())
                       if p.is_file() and p.name != "control"}
            print(build_deb(Path(a.payload), Path(a.control).read_text(encoding="utf-8"),
                            scripts, Path(a.out)))
        elif a.cmd == "apply-update":
            print(json.dumps(apply_update(
                Path(a.root), Path(a.package),
                json.loads(Path(a.manifest).read_text(encoding="utf-8")),
                read_key_file(Path(a.public_key)),
                platform_name=a.platform, arch=a.arch), indent=2))
        elif a.cmd == "rollback":
            print(json.dumps(rollback(Path(a.root)), indent=2))
        elif a.cmd == "uninstall":
            uninstall(Path(a.root), purge=a.purge); print("uninstalled")
    except UpdateRejected as exc:
        print(f"REJECTED: {exc}", file=sys.stderr); return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
