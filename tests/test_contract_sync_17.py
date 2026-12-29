"""Contract sync with VANT-SIEM Enterprise (#17): fixtures, not inventions."""
import pathlib

from vant.api import QUEUED_ENDPOINTS, VantClient

ROOT = pathlib.Path(__file__).resolve().parent.parent


def client(**over):
    cfg = {"server": {"url": "https://siem.example", "service_secret": "boot",
                      "auth_token": "agent-token"},
           "_tenant_id": "tenant-1", "commands": {"tenant_id": "spoofed"}}
    cfg.update(over)
    return VantClient(cfg)


def test_no_client_declared_tenant_header():
    headers = client()._headers()
    assert "X-Tenant-ID" not in headers
    assert headers["Authorization"] == "Bearer agent-token"
    assert "X-Service-Secret" not in headers


def test_bootstrap_secret_only_enrollment():
    c = client()
    assert c._headers(include_bootstrap=True)["X-Service-Secret"] == "boot"
    assert "Authorization" not in c._headers(include_bootstrap=True)


def test_fail_closed_without_enrolled_token():
    c = VantClient({"server": {"url": "https://x", "service_secret": "boot"}})
    assert not c.enrolled
    try:
        c.ingest_logs([{"source_type": "x"}])
        raise AssertionError("must fail closed")
    except PermissionError:
        pass
    try:
        c.pull_commands("agent-1")
        raise AssertionError("must fail closed")
    except PermissionError:
        pass


def test_dlp_only_via_aegis_never_soc_legacy():
    assert QUEUED_ENDPOINTS["dlp_threats"][0].startswith("/aegis/")
    for path, _timeout in QUEUED_ENDPOINTS.values():
        assert "/soc/" not in path
    api = (ROOT / "vant" / "api.py").read_text(encoding="utf-8")
    assert "/aegis/api/agent/dlp/" in api
    assert "dlp" not in api.split("/soc/")[0].split("QUEUED_ENDPOINTS")[0][-200:]


def test_no_default_tenant_anywhere_in_agent_code():
    offenders = []
    for path in (ROOT / "vant").rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        if "X-Tenant-ID" in text:
            offenders.append(str(path.relative_to(ROOT)))
    assert offenders == []
