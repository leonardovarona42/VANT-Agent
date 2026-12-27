import os
import tempfile
from copy import deepcopy
from pathlib import Path

import yaml

def find_config():
    """Find an existing configuration file, or return None."""
    candidates = (
        Path("config.yaml"),
        Path(os.path.expanduser("~/config.yaml")),
        Path("/etc/vant/config.yaml"),
    )
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return None


def load_config(config_path):
    """Load a config file and merge it over a fresh copy of defaults."""
    if not config_path:
        raise FileNotFoundError("No configuration path supplied")
    path = Path(config_path).expanduser()
    if not path.is_file():
        raise FileNotFoundError(str(path))

    with path.open("r", encoding="utf-8") as stream:
        user_config = yaml.safe_load(stream) or {}
    if not isinstance(user_config, dict):
        raise ValueError("Agent configuration must be a YAML mapping")

    return _deep_merge(deepcopy(DEFAULTS), user_config)


def _deep_merge(base, update):
    """Deep merge two dictionaries without mutating either input."""
    for key, value in update.items():
        if key in base and isinstance(base[key], dict) and isinstance(value, dict):
            _deep_merge(base[key], value)
        else:
            base[key] = deepcopy(value)
    return base


def save_config(config_path, config):
    """Atomically merge and persist config with owner-only file permissions."""
    if not config_path:
        raise ValueError("Configuration path is required")
    if not isinstance(config, dict):
        raise TypeError("Configuration must be a dictionary")

    path = Path(config_path).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    existing = {}
    if path.is_file():
        with path.open("r", encoding="utf-8") as stream:
            existing = yaml.safe_load(stream) or {}
        if not isinstance(existing, dict):
            raise ValueError("Existing configuration must be a YAML mapping")

    merged = _deep_merge(deepcopy(existing), config)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            yaml.safe_dump(merged, stream, sort_keys=False, allow_unicode=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        try:
            path.chmod(0o600)
        except OSError:
            pass
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
    return merged

DEFAULTS = {
    "server": {
        "url": "https://192.168.12.43",
        "auth_mode": "none",
        "auth_token": "",
        "service_secret": "",
        "tls": {
            "verify": True,
            "ca_cert": "",
            "client_cert": "",
            "client_key": "",
        },
    },
    "agent": {
        "host_name": "",
        "check_interval": 60,
        "heartbeat_interval": 300,
        "log_level": "INFO",
        "log_file": "",
    },
    "collectors": {
        "snort": {"enabled": False, "path": ""},
        "suricata": {"enabled": False, "path": ""},
        "windows_eventlog": {"enabled": False, "channels": ["Security", "System"]},
        "syslog": {"enabled": False, "path": "/var/log/syslog"},
        "journald": {"enabled": False},
        "postgres": {"enabled": False, "path": ""},
        "file_logs": {"enabled": False, "items": []},
    },
    "inventory": {
        "enabled": True,
        "interval": 300,
    },
    "dlp": {
        "enabled": True,
        "scan_paths": [],
        "scan_extensions": [".docx", ".x", ".xlsx", ".pdf", ".txt"],
        "keywords": ["clasificado", "secreto", "restringido"],
        "scan_interval": 30,
        "realtime_enabled": True,
    },
    "monitoring": {
        "enabled": False,
        "services": {
            "enabled": False,
            "monitored_services": [],
            "check_apt_updates": True,
            "apt_check_interval": 86400,
        },
    },
    "logging": {
        "level": "INFO",
        "file": "vant-agent.log",
        "max_bytes": 10485760,
        "backup_count": 5,
    },
    "rules": {
        "directory": "rules",
        "reload_interval": 300,
    },
    "cti": {
        "enabled": True,
        "update_interval": 3600,
        "data_dir": "./cti_data",
        "alienvault_otx": {
            "enabled": True,
            "update_interval": 3600
        },
        "abuse_ch": {
            "sslbl": {
                "enabled": True,
                "update_interval": 7200
            },
            "feodotracker": {
                "enabled": True,
                "update_interval": 3600
            }
        }
    },
}