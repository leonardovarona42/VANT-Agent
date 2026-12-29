import os
import copy
from pathlib import Path

import yaml

def find_config():
    """Find configuration file in standard locations"""
    # Check current directory
    if os.path.exists("config.yaml"):
        return "config.yaml"

    # Check user home directory
    home_config = os.path.expanduser("~/config.yaml")
    if os.path.exists(home_config):
        return home_config

    # Check /etc directory
    etc_config = "/etc/vant/config.yaml"
    if os.path.exists(etc_config):
        return etc_config

    return None

def load_config(config_path):
    """Load configuration from YAML file, merging with defaults"""
    config = copy.deepcopy(DEFAULTS)

    if config_path is None:
        return config

    if not os.path.exists(config_path):
        raise FileNotFoundError(f"Configuration file not found: {config_path}")

    try:
        with open(config_path, 'r', encoding='utf-8') as f:
            user_config = yaml.safe_load(f)
            if user_config:
                config = _deep_merge(config, user_config)
    except yaml.YAMLError as e:
        raise ValueError(f"Invalid YAML in configuration file {config_path}: {e}") from e

    return config

def _deep_merge(base, update):
    """Deep merge two dictionaries"""
    for key, value in update.items():
        if key in base and isinstance(base[key], dict) and isinstance(value, dict):
            _deep_merge(base[key], value)
        else:
            base[key] = value
    return base

def save_config(config_path, updates):
    """Merge updates into a YAML configuration file and save it atomically."""
    config = {}
    if os.path.exists(config_path):
        with open(config_path, 'r', encoding='utf-8') as f:
            config = yaml.safe_load(f) or {}

    config = _deep_merge(config, updates)
    path = Path(config_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    temporary = path.with_name(f".{path.name}.tmp")
    with open(temporary, 'w', encoding='utf-8') as f:
        yaml.safe_dump(config, f, default_flow_style=False, sort_keys=False)
    os.replace(temporary, path)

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
        "fim": {"enabled": False, "paths": [], "recursive": True},
        "vulnscan": {"enabled": False, "rules": []},
        # NDR/XDR/UEBA (#18): metadata only, no payload capture, opt-in.
        "ndr": {
            "enabled": False, "flow_enabled": True,
            "dns_log_path": "", "tls_log_path": "", "auth_log_path": "",
            "allow_domains": [], "deny_domains": [],
            "domain_redaction": "none", "dns_volume_threshold": 100,
            "budget": {"max_events_per_cycle": 1000,
                       "max_bytes_per_cycle": 1048576,
                       "min_interval_seconds": 15},
        },
    },
    "inventory": {
        "enabled": True,
        "interval": 300,
    },
    # Governed SOAR/EDR commands (#13/#6). Off by default; when enabled,
    # destructive actions are simulated until dry_run is explicitly
    # disabled locally, and polling fails closed without agent id,
    # tenant id and auth token. See docs/COMMANDS.md.
    "commands": {
        "enabled": False,
        "dry_run": True,
        "tenant_id": "",
        "poll_interval_seconds": 30,
        "max_poll_interval_seconds": 600,
        "command_ttl_seconds": 900,
        "state_path": "",
        # Empty = full governed allowlist; entries can only narrow it.
        "allowed_types": [],
        "firewall": {
            # Real firewall changes additionally require dry_run: false.
            "allow_real": False,
            "max_ttl_seconds": 86400,
        },
        # EDR actions (#6): quarantine dry-run unless locally opted in
        # AND dry_run is false; paths only under allow_roots.
        "edr": {"allow_roots": [], "quarantine_dir": "",
                "allow_real_quarantine": False},
        "signing": {
            # Ed25519-signed command envelopes are required by default;
            # channel auth alone never authorizes execution. Pin the
            # server public key(s) here (key_id -> hex). Setting
            # required: false is an insecure migration opt-out.
            "required": True,
            "public_keys": {},
            "max_lifetime_seconds": 900,
        },
    },
    # Screen sharing (#32): consent is local-only and never grantable by
    # a remote command or push_config.
    "screen_share": {
        "consent_granted": False,
        "max_duration_seconds": 900,
    },
    "dlp": {
        "enabled": True,
        "scan_paths": [],
        "scan_extensions": [".docx", ".x", ".xlsx", ".pdf", ".txt"],
        "keywords": ["clasificado", "secreto", "restringido"],
        "scan_interval": 30,
        "realtime_enabled": True,
    },
    # Reliable offline delivery (#7): queue-first for all telemetry and
    # command results. Overflow raises to producers (visible
    # backpressure); dead letters are metrics-visible, never silent.
    "delivery": {
        "enabled": True,
        "path": "",  # default: <config_dir>/.vant_state/offline_queue.db
        "max_bytes": 50 * 1024 * 1024,
        "max_items": 10000,
        "max_item_bytes": 5 * 1024 * 1024,
        "max_retries": 0,  # 0 = retry transient failures indefinitely
        "base_backoff_seconds": 5,
        "max_backoff_seconds": 900,
        "lease_seconds": 120,
        "batch_size": 50,
        "poll_interval_seconds": 2,
        "idle_interval_seconds": 10,
    },
    "monitoring": {
        "enabled": False,
        "infrastructure": {
            "enabled": False,
            "interval": 60,
            "disk_paths": [],
        },
        "processes": {
            "enabled": False,
            "include_command_line": False,
            "include_user": True,
            "hash_user": False,
            "hash_executables": False,
            "interval_seconds": 300,
            "max_processes": 5000,
            "max_connections": 10000,
        },
        "services": {
            "enabled": False,
            "monitored_services": [],
            "check_apt_updates": True,
            "apt_check_interval": 86400,
        },
        # HTTP/TCP/DNS probes + certificate expiry (#12), allowlisted.
        "probes": {
            "enabled": False, "timeout_seconds": 5, "allow_hosts": [],
            "cert_warn_days": 30, "targets": [],
            "budget": {"max_events_per_cycle": 256,
                       "min_interval_seconds": 60},
        },
    },
    # Credential lifecycle (#9): rotation windows; server owns issuance.
    "identity": {"rotate_before_seconds": 86400,
                 "max_age_seconds": 2592000},
    # Tamper baseline (#8): paths hashed and compared each cycle.
    "tamper": {"enabled": False, "paths": []},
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