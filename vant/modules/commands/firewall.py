"""Governed firewall adapters for EDR ``block_ip`` / ``unblock_ip`` (#6).

Safety model:

* Dry-run by default, never real by accident. An adapter only touches
  the host firewall when constructed with ``allow_real=True`` *and* the
  caller passes ``dry_run=False`` (the executor additionally requires
  both ``commands.dry_run: false`` and ``commands.firewall.allow_real:
  true`` in local config). Dry-run returns the exact argv plan and
  executes nothing.
* Commands are argv lists executed without a shell; the target is
  validated with :mod:`ipaddress` before any argv is built, so no
  payload string can become an extra argument.
* Overly broad or dangerous targets are rejected (default route,
  loopback, multicast, unspecified, very wide prefixes).
* Linux uses a dedicated nftables table ``inet vant`` with two separate
  base chains, ``vant_input`` (hook input) and ``vant_output`` (hook
  output), policy accept. VANT never writes to another table/chain and
  never flushes anything.
* Every block rule carries the deterministic comment
  ``vant-block-<hash>``. Reversal lists the table, parses the *real
  kernel handles* of rules whose comment matches exactly, and deletes
  only those handles. Rules without that exact comment — including
  other VANT blocks and any foreign rule that somehow landed in our
  chains — are never touched.
* Idempotent: blocking an already-blocked target finds the existing
  rule by comment and adds no duplicate; unblocking an absent rule is
  a successful no-op. Table/chain creation checks what exists first
  and refuses to adopt a chain whose hook differs from ours.
* TTL + restart: blocks (with handles) are persisted by the executor in
  the command state store. ``reconcile`` re-applies still-valid real
  blocks that vanished (reboot / ruleset reload), removes expired
  ones, and removes orphan ``vant-block-*`` rules that have no state
  record (crash between kernel add and state save would otherwise
  leave a block with no TTL). Simulated (dry-run) blocks are never
  promoted to real rules by reconciliation.
* Windows mirrors this with ``netsh advfirewall``: deterministic rule
  names ``vant-block-<hash>-in|out``, existence checked before adding
  (netsh happily creates duplicates otherwise), deletion by exact
  name, "no rules match" treated as already-absent.
"""
import hashlib
import ipaddress
import json
import re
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

NFT_TABLE = "vant"
NFT_CHAINS = {"input": "vant_input", "output": "vant_output"}
NFT_PRIORITY = "-10"
_RULE_NAME_RE = re.compile(r"^vant-block-[0-9a-f]{16}$")


class FirewallValidationError(ValueError):
    pass


class FirewallExecutionError(RuntimeError):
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


def is_vant_rule_name(name):
    return isinstance(name, str) and bool(_RULE_NAME_RE.match(name))


def _default_runner(argv):
    return subprocess.run(argv, capture_output=True, text=True, timeout=30, shell=False)


# ---------------------------------------------------------------------------
# nftables output parsing (real handles)
# ---------------------------------------------------------------------------
def parse_nft_json_ruleset(text):
    """Parse ``nft -j -a list table inet vant`` output.

    Returns ``{"table": bool, "chains": {name: {hook, handle}},
    "rules": [{chain, handle, comment, expr}]}``. Raises
    :class:`FirewallExecutionError` on unparseable output: guessing at
    kernel state before deleting rules is not acceptable.
    """
    try:
        data = json.loads(text)
        entries = data["nftables"]
    except (ValueError, KeyError, TypeError) as exc:
        raise FirewallExecutionError(f"unparseable nft JSON output: {exc}") from exc
    result = {"table": False, "chains": {}, "rules": []}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if "table" in entry:
            table = entry["table"] or {}
            if table.get("family") == "inet" and table.get("name") == NFT_TABLE:
                result["table"] = True
        elif "chain" in entry:
            chain = entry["chain"] or {}
            if chain.get("table") == NFT_TABLE and chain.get("name"):
                result["chains"][chain["name"]] = {
                    "hook": chain.get("hook"),
                    "handle": chain.get("handle"),
                    "type": chain.get("type"),
                    "prio": chain.get("prio"),
                    "policy": chain.get("policy"),
                }
        elif "rule" in entry:
            rule = entry["rule"] or {}
            if rule.get("table") != NFT_TABLE:
                continue
            result["rules"].append({
                "chain": rule.get("chain"),
                "handle": rule.get("handle"),
                "comment": rule.get("comment"),
                "expr": rule.get("expr") or [],
            })
    return result


_NFT_TEXT_CHAIN_RE = re.compile(
    r"^\s*chain\s+(\S+)\s*\{\s*$")
_NFT_TEXT_HOOK_RE = re.compile(
    r"type\s+filter\s+hook\s+(input|output|forward)\s+priority\s+(-?\d+)")
_NFT_TEXT_RULE_RE = re.compile(
    r'^\s*(?P<body>.+?)\s+comment\s+"(?P<comment>[^"]*)"\s*#\s*handle\s+(?P<handle>\d+)\s*$')
_NFT_TEXT_RULE_NO_COMMENT_RE = re.compile(
    r"^\s*(?P<body>\S.*?)\s*#\s*handle\s+(?P<handle>\d+)\s*$")


def parse_nft_text_ruleset(text):
    """Parse ``nft -a list table inet vant`` text output (fallback path).

    Same shape as :func:`parse_nft_json_ruleset`. Only lines carrying a
    ``# handle N`` suffix inside a chain block are treated as rules.
    """
    result = {"table": False, "chains": {}, "rules": []}
    current_chain = None
    for line in (text or "").splitlines():
        if re.match(r"^\s*table\s+inet\s+vant\s*\{", line):
            result["table"] = True
            continue
        chain_match = _NFT_TEXT_CHAIN_RE.match(line)
        if chain_match:
            current_chain = chain_match.group(1)
            result["chains"].setdefault(
                current_chain, {"hook": None, "handle": None})
            continue
        if line.strip() == "}" and current_chain:
            current_chain = None
            continue
        if current_chain is None:
            continue
        hook_match = _NFT_TEXT_HOOK_RE.search(line)
        if hook_match:
            result["chains"][current_chain]["hook"] = hook_match.group(1)
            continue
        rule_match = _NFT_TEXT_RULE_RE.match(line)
        if rule_match:
            result["rules"].append({
                "chain": current_chain,
                "handle": int(rule_match.group("handle")),
                "comment": rule_match.group("comment"),
                "expr": rule_match.group("body").strip(),
            })
            continue
        bare_match = _NFT_TEXT_RULE_NO_COMMENT_RE.match(line)
        if bare_match and "policy" not in line:
            result["rules"].append({
                "chain": current_chain,
                "handle": int(bare_match.group("handle")),
                "comment": None,
                "expr": bare_match.group("body").strip(),
            })
    return result


def _rule_mentions_target(rule, target):
    """Best-effort check that a parsed rule matches the expected target.

    The comment is a hash of target/direction/protocol/port, so a
    comment match already implies the parameters; this guards against
    a foreign rule reusing our comment with a different match. For
    JSON exprs the address appears as a prefix addr or plain string;
    a host route may render as the bare address without ``/32``.
    """
    bare = target.split("/")[0]
    blob = json.dumps(rule.get("expr")) if not isinstance(
        rule.get("expr"), str) else rule["expr"]
    return target in blob or bare in blob


class FirewallAdapter:
    """Base adapter: dry-run plans, real execution only if allowed."""

    name = "base"

    def __init__(self, allow_real=False, runner=None, clock=None):
        self.allow_real = bool(allow_real)
        self._runner = runner or _default_runner
        self._clock = clock or time.time

    # -- plumbing --------------------------------------------------------
    def _is_real(self, dry_run):
        return not dry_run and self.allow_real

    def _run(self, argv, check=True):
        proc = self._runner(argv)
        rc = getattr(proc, "returncode", 1)
        if check and rc != 0:
            stderr = (getattr(proc, "stderr", "") or "").strip()[:500]
            raise FirewallExecutionError(
                f"firewall command failed rc={rc}: {' '.join(argv)}: {stderr}")
        return proc

    @staticmethod
    def _output_record(argv, proc):
        return {
            "argv": argv,
            "returncode": getattr(proc, "returncode", None),
            "stdout": (getattr(proc, "stdout", "") or "")[:500],
            "stderr": (getattr(proc, "stderr", "") or "")[:500],
        }

    # subclasses implement
    def block_argv(self, req, rule_name):  # pragma: no cover - abstract
        raise NotImplementedError

    def unblock_argv(self, req, rule_name):  # pragma: no cover - abstract
        raise NotImplementedError

    def _block_real(self, req, rule_name):  # pragma: no cover - abstract
        raise NotImplementedError

    def _unblock_real(self, req, rule_name):  # pragma: no cover - abstract
        raise NotImplementedError

    def list_vant_rules(self):  # pragma: no cover - abstract
        """Real-mode inventory: [{chain/name, handle, comment/rule_name}]."""
        raise NotImplementedError

    # -- public API --------------------------------------------------------
    def block(self, req, dry_run=True):
        rule_name = rule_name_for(
            req["target"], req["direction"], req["protocol"], req["port"])
        now = self._clock()
        if self._is_real(dry_run):
            plan = self._block_real(req, rule_name)
        else:
            plan = {"dry_run": True, "executed": False,
                    "argv": self.block_argv(req, rule_name), "handles": {}}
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
            req["target"], req["direction"], req["protocol"], req["port"])
        if not is_vant_rule_name(rule_name):
            raise FirewallValidationError(
                f"refusing to remove non-VANT rule: {rule_name!r}")
        if self._is_real(dry_run):
            plan = self._unblock_real(req, rule_name)
        else:
            plan = {"dry_run": True, "executed": False,
                    "argv": self.unblock_argv(req, rule_name),
                    "removed": [], "already_absent": None}
        return {"rule_name": rule_name, "target": req["target"],
                "adapter": self.name, **plan}

    def reconcile(self, blocks, dry_run=True, now=None):
        """Reconcile persisted blocks with the real firewall.

        ``blocks`` is the state-store mapping rule_name -> block record.
        Returns ``{"expired": [...], "reapplied": [...],
        "orphans_removed": [...], "kept": [...], "errors": {...}}``.
        In dry-run nothing is executed and only expiry of *simulated*
        blocks is reported as removable; real blocks are kept so their
        state is not dropped while the kernel rule still exists.
        """
        now = self._clock() if now is None else now
        result = {"expired": [], "reapplied": [], "orphans_removed": [],
                  "kept": [], "errors": {}}
        real = self._is_real(dry_run)
        present = {}
        if real:
            for rule in self.list_vant_rules():
                present.setdefault(rule["rule_name"], []).append(rule)

        for rule_name, block in sorted((blocks or {}).items()):
            if not is_vant_rule_name(rule_name):
                result["errors"][rule_name] = "non-VANT rule name in state"
                continue
            expired = float(block.get("expires_at", 0)) <= now
            was_simulated = bool(block.get("dry_run", True))
            try:
                req = validate_block_request({
                    "target": block["target"],
                    "direction": block.get("direction", "both"),
                    "protocol": block.get("protocol", "any"),
                    "port": block.get("port"),
                    "ttl_seconds": block.get("ttl_seconds", DEFAULT_TTL_SECONDS),
                })
            except Exception as exc:
                result["errors"][rule_name] = f"invalid persisted block: {exc}"
                continue
            if expired:
                if was_simulated:
                    result["expired"].append(rule_name)  # nothing in kernel
                elif real:
                    self._unblock_real(req, rule_name)
                    result["expired"].append(rule_name)
                else:
                    # Real kernel rule, but we are not allowed to touch
                    # it now: keep the record so a later real reconcile
                    # (or unblock) still knows exactly what to remove.
                    result["kept"].append(rule_name)
                continue
            if was_simulated or not real:
                result["kept"].append(rule_name)
                continue
            if rule_name in present:
                result["kept"].append(rule_name)
            else:
                # Still within TTL but gone from the kernel (restart /
                # ruleset reload): re-apply exactly the persisted block.
                self._block_real(req, rule_name)
                result["reapplied"].append(rule_name)

        if real:
            known = set((blocks or {}).keys())
            for rule_name in sorted(present):
                if rule_name not in known and is_vant_rule_name(rule_name):
                    # Orphan: in our chains with our comment format but
                    # no state record, hence no known TTL. Remove only
                    # that rule; foreign rules are never listed here.
                    try:
                        self._remove_orphan(rule_name)
                        result["orphans_removed"].append(rule_name)
                    except Exception as exc:
                        result["errors"][rule_name] = str(exc)
        return result

    def _remove_orphan(self, rule_name):  # pragma: no cover - abstract
        raise NotImplementedError


class LinuxFirewallAdapter(FirewallAdapter):
    """nftables: table ``inet vant``, chains vant_input/vant_output."""

    name = "linux-nft"

    def _hooks(self, req):
        if req["direction"] == "both":
            return ["input", "output"]
        return ["input" if req["direction"] == "in" else "output"]

    def _match(self, req, hook):
        family = "ip" if ":" not in req["target"] else "ip6"
        field = "saddr" if hook == "input" else "daddr"
        parts = [family, field, req["target"]]
        if req["protocol"] in ("tcp", "udp"):
            parts.append(req["protocol"])
            if req["port"]:
                parts += ["dport" if hook == "output" else "sport",
                          str(req["port"])]
        elif req["protocol"] == "icmp":
            parts.append("icmp" if family == "ip" else "icmpv6")
        return parts

    def _list_argv(self):
        return ["nft", "-j", "-a", "list", "table", "inet", NFT_TABLE]

    def _ensure_argv(self, hooks):
        argv = [["nft", "add", "table", "inet", NFT_TABLE]]
        for hook in hooks:
            argv.append([
                "nft", "add", "chain", "inet", NFT_TABLE, NFT_CHAINS[hook],
                "{", "type", "filter", "hook", hook,
                "priority", NFT_PRIORITY, ";", "policy", "accept", ";", "}",
            ])
        return argv

    def _add_rule_argv(self, req, rule_name, hook):
        return (["nft", "add", "rule", "inet", NFT_TABLE, NFT_CHAINS[hook]]
                + self._match(req, hook)
                + ["drop", "comment", rule_name])

    def block_argv(self, req, rule_name):
        hooks = self._hooks(req)
        return ([self._list_argv()] + self._ensure_argv(hooks)
                + [self._add_rule_argv(req, rule_name, hook) for hook in hooks]
                + [self._list_argv()])

    def unblock_argv(self, req, rule_name):
        # Handles are only known from a real listing; the dry-run plan
        # shows the listing plus the delete shape with a placeholder.
        return [
            self._list_argv(),
            ["nft", "delete", "rule", "inet", NFT_TABLE,
             "<chain-of-rule>", "handle", f"<handle-for:{rule_name}>"],
        ]

    # -- real execution ----------------------------------------------------
    def _list_ruleset(self):
        """Parsed ruleset, or empty structure if our table is absent."""
        proc = self._run(self._list_argv(), check=False)
        if getattr(proc, "returncode", 1) != 0:
            stderr = (getattr(proc, "stderr", "") or "").lower()
            if "no such file" in stderr or "does not exist" in stderr \
                    or "no such" in stderr:
                return {"table": False, "chains": {}, "rules": []}
            raise FirewallExecutionError(
                f"nft list failed rc={proc.returncode}: "
                f"{(getattr(proc, 'stderr', '') or '')[:500]}")
        return parse_nft_json_ruleset(getattr(proc, "stdout", "") or "")

    def _ensure_table_chains(self, ruleset, hooks, outputs):
        if not ruleset["table"]:
            argv = ["nft", "add", "table", "inet", NFT_TABLE]
            outputs.append(self._output_record(argv, self._run(argv)))
            ruleset = {"table": True, "chains": {}, "rules": []}
        for hook in hooks:
            chain_name = NFT_CHAINS[hook]
            existing = ruleset["chains"].get(chain_name)
            if existing is not None:
                if existing.get("hook") not in (None, hook):
                    raise FirewallExecutionError(
                        f"chain {chain_name} exists with hook "
                        f"{existing.get('hook')!r}, expected {hook!r}; "
                        "refusing to adopt a foreign chain")
                continue
            argv = self._ensure_argv([hook])[1]
            outputs.append(self._output_record(argv, self._run(argv)))
        return ruleset

    def _block_real(self, req, rule_name):
        hooks = self._hooks(req)
        outputs = []
        ruleset = self._list_ruleset()
        ruleset = self._ensure_table_chains(ruleset, hooks, outputs)
        existing = {}
        for rule in ruleset["rules"]:
            if rule.get("comment") == rule_name:
                if not _rule_mentions_target(rule, req["target"]):
                    raise FirewallExecutionError(
                        f"rule with comment {rule_name} exists but does "
                        f"not match target {req['target']}; refusing to "
                        "adopt or duplicate it")
                existing[rule["chain"]] = rule["handle"]
        added = []
        for hook in hooks:
            chain_name = NFT_CHAINS[hook]
            if chain_name in existing:
                continue  # idempotent: already blocked in this chain
            argv = self._add_rule_argv(req, rule_name, hook)
            outputs.append(self._output_record(argv, self._run(argv)))
            added.append(chain_name)
        # Re-list to capture the real kernel handles we now own.
        handles = {}
        for rule in self._list_ruleset()["rules"]:
            if rule.get("comment") == rule_name:
                handles[rule["chain"]] = rule["handle"]
        missing = [NFT_CHAINS[h] for h in hooks if NFT_CHAINS[h] not in handles]
        if missing:
            raise FirewallExecutionError(
                f"block rule {rule_name} not present after add in {missing}")
        return {"dry_run": False, "executed": True,
                "argv": [o["argv"] for o in outputs], "outputs": outputs,
                "handles": handles, "already_present": not added,
                "added_chains": added}

    def _delete_by_comment(self, rule_name):
        """Delete exactly the rules carrying ``rule_name`` as comment."""
        removed = []
        outputs = []
        for rule in self._list_ruleset()["rules"]:
            if rule.get("comment") != rule_name:
                continue  # foreign or other VANT rule: never touched
            if rule.get("chain") not in NFT_CHAINS.values():
                continue
            if not isinstance(rule.get("handle"), int):
                raise FirewallExecutionError(
                    f"rule {rule_name} in {rule.get('chain')} has no "
                    "parseable handle; refusing to guess")
            argv = ["nft", "delete", "rule", "inet", NFT_TABLE,
                    rule["chain"], "handle", str(rule["handle"])]
            outputs.append(self._output_record(argv, self._run(argv)))
            removed.append({"chain": rule["chain"], "handle": rule["handle"]})
        return removed, outputs

    def _unblock_real(self, req, rule_name):
        removed, outputs = self._delete_by_comment(rule_name)
        return {"dry_run": False, "executed": True,
                "argv": [o["argv"] for o in outputs], "outputs": outputs,
                "removed": removed, "already_absent": not removed}

    def _remove_orphan(self, rule_name):
        self._delete_by_comment(rule_name)

    def list_vant_rules(self):
        return [
            {"rule_name": rule["comment"], "chain": rule["chain"],
             "handle": rule["handle"]}
            for rule in self._list_ruleset()["rules"]
            if is_vant_rule_name(rule.get("comment") or "")
            and rule.get("chain") in NFT_CHAINS.values()
        ]


class WindowsFirewallAdapter(FirewallAdapter):
    """netsh advfirewall: deterministic vant-block-*-in|out rule names."""

    name = "windows-netsh"

    def _directions(self, req):
        return ["in", "out"] if req["direction"] == "both" else [req["direction"]]

    @staticmethod
    def _win_name(rule_name, direction):
        return f"{rule_name}-{direction}"

    def _show_argv(self, win_name):
        return ["netsh", "advfirewall", "firewall", "show", "rule",
                f"name={win_name}"]

    def _add_argv(self, req, rule_name, direction):
        cmd = [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name={self._win_name(rule_name, direction)}",
            f"dir={direction}",
            "action=block",
            f"remoteip={req['target']}",
            "enable=yes",
            f"description=VANT governed block {rule_name}",
        ]
        if req["protocol"] != "any":
            cmd.append(f"protocol={req['protocol'].upper()}")
            if req["port"]:
                cmd.append(f"remoteport={req['port']}")
        return cmd

    def _delete_argv(self, win_name):
        return ["netsh", "advfirewall", "firewall", "delete", "rule",
                f"name={win_name}"]

    def block_argv(self, req, rule_name):
        argv = []
        for direction in self._directions(req):
            argv.append(self._show_argv(self._win_name(rule_name, direction)))
            argv.append(self._add_argv(req, rule_name, direction))
        return argv

    def unblock_argv(self, req, rule_name):
        return [self._delete_argv(self._win_name(rule_name, direction))
                for direction in self._directions(req)]

    # -- real execution ----------------------------------------------------
    def _rule_exists(self, win_name):
        proc = self._run(self._show_argv(win_name), check=False)
        stdout = getattr(proc, "stdout", "") or ""
        if getattr(proc, "returncode", 1) != 0:
            return False
        # netsh prints the rule block (localized labels); the rule name
        # itself is not localized. "No rules match" also yields rc != 0
        # on current Windows, but check the text as well.
        return win_name in stdout and "no rules match" not in stdout.lower()

    def _block_real(self, req, rule_name):
        outputs = []
        added, present = [], []
        for direction in self._directions(req):
            win_name = self._win_name(rule_name, direction)
            if self._rule_exists(win_name):
                present.append(win_name)  # idempotent: no duplicate add
                continue
            argv = self._add_argv(req, rule_name, direction)
            outputs.append(self._output_record(argv, self._run(argv)))
            added.append(win_name)
        return {"dry_run": False, "executed": True,
                "argv": [o["argv"] for o in outputs], "outputs": outputs,
                "handles": {}, "rules": added + present,
                "already_present": not added}

    def _delete_named(self, win_name):
        argv = self._delete_argv(win_name)
        proc = self._run(argv, check=False)
        stdout = (getattr(proc, "stdout", "") or "").lower()
        if getattr(proc, "returncode", 1) == 0:
            return True, self._output_record(argv, proc)
        if "no rules match" in stdout:
            return False, self._output_record(argv, proc)  # already absent
        raise FirewallExecutionError(
            f"netsh delete failed rc={proc.returncode} for {win_name}: "
            f"{(getattr(proc, 'stdout', '') or '')[:300]}")

    def _unblock_real(self, req, rule_name):
        removed, outputs = [], []
        for direction in self._directions(req):
            win_name = self._win_name(rule_name, direction)
            deleted, record = self._delete_named(win_name)
            outputs.append(record)
            if deleted:
                removed.append({"chain": direction, "name": win_name})
        return {"dry_run": False, "executed": True,
                "argv": [o["argv"] for o in outputs], "outputs": outputs,
                "removed": removed, "already_absent": not removed}

    def _remove_orphan(self, rule_name):
        for direction in ("in", "out"):
            self._delete_named(self._win_name(rule_name, direction))

    def list_vant_rules(self):
        # netsh has no cheap "list our rules" verb; show-all output is
        # large but parseable. Only exact vant-block-*-in|out names in
        # the Rule Name field are reported.
        proc = self._run(
            ["netsh", "advfirewall", "firewall", "show", "rule", "name=all"],
            check=False)
        if getattr(proc, "returncode", 1) != 0:
            raise FirewallExecutionError("netsh show rule name=all failed")
        rules = []
        for line in (getattr(proc, "stdout", "") or "").splitlines():
            match = re.search(r"(vant-block-[0-9a-f]{16})-(in|out)\s*$",
                              line.strip())
            if match and (":" in line):
                rules.append({"rule_name": match.group(1),
                              "chain": match.group(2), "handle": None})
        return rules


def default_adapter(allow_real=False, runner=None, clock=None, platform=None):
    platform = platform or sys.platform
    cls = WindowsFirewallAdapter if platform.startswith("win") else LinuxFirewallAdapter
    return cls(allow_real=allow_real, runner=runner, clock=clock)
