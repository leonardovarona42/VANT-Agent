"""Governed firewall adapters for EDR ``block_ip`` / ``unblock_ip`` (#6).

Safety model:

* Dry-run by default. An adapter only touches the host firewall when it was
  constructed with ``allow_real=True`` *and* the executor was configured with
  ``dry_run: false`` plus ``commands.firewall.allow_real: true`` (two
  explicit local opt-ins). Tests inject a mock ``runner`` and never execute
  a real firewall command.
* Commands are argv lists executed without a shell; the target is validated
  with :mod:`ipaddress` before any argv is built, so no payload string can
  become an extra argument.
* Overly broad or dangerous targets are rejected (default route, loopback,
  multicast, unspecified, very wide prefixes).
* Every block carries a TTL and a deterministic rule name, so expiry and
  ``unblock_ip`` rollback remove exactly the rule that was added.
"""
import hashlib
import ipaddress
import subprocess
import sys
import time

DIRECTIONS = {"in", "out", "both"}
PROTOCOLS = {"any", "tcp", "udp", "icmp"}
MIN_TTL_SECONDS = 60
MAX_TTL_SECONDS = 86400
DEFAULT_TTL_SECONDS = 3600
# Widest prefixes we are willing to block: /8 IPv4, /32 IPv6.
_MIN_PREFIXLEN = {4: 8, 6: 32}


class FirewallValidationError(ValueError):
    pass


def validate_target(value):
    """Return a normalized ``ipaddress`` network or raise."""
    if not isinstance(value, str) or not value.strip():
        raise FirewallValidationError("target must be a non-empty IP or CIDR string")
    text = value.strip()
    if any(ch in text for ch in " \t\r\n;|&$`'\"<>"):
        raise FirewallValidationError(f"invalid target: {value!r}")
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError as exc:
        raise FirewallValidationError(f"invalid IP/CIDR target: {value!r}") from exc
    if network.prefixlen == 0:
        raise FirewallValidationError("refusing to block the default route (0.0.0.0/0 or ::/0)")
    if network.prefixlen < _MIN_PREFIXLEN[network.version]:
        raise FirewallValidationError(
            f"prefix too broad to block safely: {network} "
            f"(minimum /{_MIN_PREFIXLEN[network.version]} for IPv{network.version})"
        )
    addr = network.network_address
    if addr.is_loopback or addr.is_multicast or addr.is_unspecified or addr.is_link_local:
        raise FirewallValidationError(f"refusing to block special-use address: {network}")
    return network


def validate_block_request(payload, max_ttl=MAX_TTL_SECONDS):
    """Validate a block_ip/unblock_ip payload; return normalized fields."""
    target_raw = payload.get("target") or payload.get("ip") or payload.get("cidr")
    network = validate_target(target_raw)

    direction = str(payload.get("direction", "both")).lower()
    if direction not in DIRECTIONS:
        raise FirewallValidationError(f"direction must be one of {sorted(DIRECTIONS)}")
    protocol = str(payload.get("protocol", "any")).lower()
    if protocol not in PROTOCOLS:
        raise FirewallValidationError(f"protocol must be one of {sorted(PROTOCOLS)}")

    port = payload.get("port")
    if port is not None:
        if protocol not in ("tcp", "udp"):
            raise FirewallValidationError("port is only valid with protocol tcp/udp")
        if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
            raise FirewallValidationError("port must be an integer in 1..65535")

    ttl = payload.get("ttl_seconds", DEFAULT_TTL_SECONDS)
    if isinstance(ttl, bool) or not isinstance(ttl, (int, float)):
        raise FirewallValidationError("ttl_seconds must be a number")
    ttl = int(ttl)
    cap = max(MIN_TTL_SECONDS, min(int(max_ttl), MAX_TTL_SECONDS))
    if ttl < MIN_TTL_SECONDS or ttl > cap:
        raise FirewallValidationError(f"ttl_seconds must be in {MIN_TTL_SECONDS}..{cap}")

    return {
        "network": network,
        "target": str(network),
        "direction": direction,
        "protocol": protocol,
        "port": port,
        "ttl_seconds": ttl,
    }


def rule_name_for(target, direction, protocol, port):
    digest = hashlib.sha256(
        f"{target}|{direction}|{protocol}|{port or ''}".encode("utf-8")
    ).hexdigest()[:16]
    return f"vant-block-{digest}"


def _default_runner(argv):
    return subprocess.run(argv, capture_output=True, text=True, timeout=30, shell=False)


class FirewallAdapter:
    """Base adapter: builds argv plans, executes only if explicitly allowed."""

    name = "base"

    def __init__(self, allow_real=False, runner=None, clock=None):
        self.allow_real = bool(allow_real)
        self._runner = runner or _default_runner
        self._clock = clock or time.time

    # subclasses implement argv construction
    def block_argv(self, req, rule_name):  # pragma: no cover - abstract
        raise NotImplementedError

    def unblock_argv(self, req, rule_name):  # pragma: no cover - abstract
        raise NotImplementedError

    def _execute(self, argv_list, dry_run):
        if dry_run or not self.allow_real:
            return {"dry_run": True, "executed": False, "argv": argv_list}
        outputs = []
        for argv in argv_list:
            proc = self._runner(argv)
            outputs.append(
                {
                    "argv": argv,
                    "returncode": getattr(proc, "returncode", None),
                    "stdout": (getattr(proc, "stdout", "") or "")[:500],
                    "stderr": (getattr(proc, "stderr", "") or "")[:500],
                }
            )
            if getattr(proc, "returncode", 1) != 0:
                raise RuntimeError(f"firewall command failed: {argv[0]} rc={proc.returncode}")
        return {"dry_run": False, "executed": True, "argv": argv_list, "outputs": outputs}

    def block(self, req, dry_run=True):
        rule_name = rule_name_for(req["target"], req["direction"], req["protocol"], req["port"])
        now = self._clock()
        plan = self._execute(self.block_argv(req, rule_name), dry_run)
        return {
            "rule_name": rule_name,
            "target": req["target"],
            "direction": req["direction"],
            "protocol": req["protocol"],
            "port": req["port"],
            "ttl_seconds": req["ttl_seconds"],
            "created_at": now,
            "expires_at": now + req["ttl_seconds"],
            "adapter": self.name,
            **plan,
        }

    def unblock(self, req, rule_name=None, dry_run=True):
        rule_name = rule_name or rule_name_for(
            req["target"], req["direction"], req["protocol"], req["port"]
        )
        plan = self._execute(self.unblock_argv(req, rule_name), dry_run)
        return {"rule_name": rule_name, "target": req["target"], "adapter": self.name, **plan}


class LinuxFirewallAdapter(FirewallAdapter):
    """nftables argv plans (table ``inet vant``, chain ``vant_block``)."""

    name = "linux-nft"

    def _directions(self, req):
        return ["input", "output"] if req["direction"] == "both" else [
            "input" if req["direction"] == "in" else "output"
        ]

    def _match(self, req, chain):
        family = "ip" if ":" not in req["target"] else "ip6"
        field = "saddr" if chain == "input" else "daddr"
        parts = [family, field, req["target"]]
        if req["protocol"] in ("tcp", "udp"):
            parts.append(req["protocol"])
            if req["port"]:
                parts += ["dport" if chain == "output" else "sport", str(req["port"])]
        elif req["protocol"] == "icmp":
            parts.append("icmp" if family == "ip" else "icmpv6")
        return parts

    def block_argv(self, req, rule_name):
        argv = [
            ["nft", "add", "table", "inet", "vant"],
            ["nft", "add", "chain", "inet", "vant", "vant_block",
             "{", "type", "filter", "hook", "input", "priority", "-10", ";", "}"],
        ]
        for chain in self._directions(req):
            argv.append(
                ["nft", "add", "rule", "inet", "vant", "vant_block"]
                + self._match(req, chain)
                + ["drop", "comment", rule_name]
            )
        return argv

    def unblock_argv(self, req, rule_name):
        # nftables deletes by handle; the governed rollback path lists rules
        # and deletes the handle carrying our comment. Expressed as argv
        # plan steps so dry-run/audit show exactly what would happen.
        return [
            ["nft", "-a", "list", "chain", "inet", "vant", "vant_block"],
            ["nft", "delete", "rule", "inet", "vant", "vant_block",
             "handle", f"<handle-for:{rule_name}>"],
        ]


class WindowsFirewallAdapter(FirewallAdapter):
    """netsh advfirewall argv plans (rule name = deterministic vant-block-*)."""

    name = "windows-netsh"

    def _directions(self, req):
        return ["in", "out"] if req["direction"] == "both" else [req["direction"]]

    def block_argv(self, req, rule_name):
        argv = []
        for direction in self._directions(req):
            cmd = [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_name}-{direction}",
                f"dir={direction}",
                "action=block",
                f"remoteip={req['target']}",
                "enable=yes",
            ]
            if req["protocol"] != "any":
                cmd.append(f"protocol={req['protocol'].upper()}")
                if req["port"]:
                    cmd.append(f"remoteport={req['port']}")
            argv.append(cmd)
        return argv

    def unblock_argv(self, req, rule_name):
        return [
            ["netsh", "advfirewall", "firewall", "delete", "rule",
             f"name={rule_name}-{direction}"]
            for direction in self._directions(req)
        ]


def default_adapter(allow_real=False, runner=None, clock=None, platform=None):
    platform = platform or sys.platform
    cls = WindowsFirewallAdapter if platform.startswith("win") else LinuxFirewallAdapter
    return cls(allow_real=allow_real, runner=runner, clock=clock)
