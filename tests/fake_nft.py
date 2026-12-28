"""Stateful in-memory nftables double emitting realistic `nft -j -a` JSON.

This is NOT the real kernel: in the CI/dev sandbox netlink is blocked
(``nft list ruleset`` -> "Unable to initialize Netlink socket:
Operation not permitted", also under ``unshare -rn``), so the real
adapter path is exercised against this double, which reproduces the
observable contract the adapter relies on: table/chain/rule handles,
JSON listing shape, comment round-trip, and error codes for a missing
table/chain/handle. Parser tests additionally run against captured-
style text/JSON fixtures. A privileged-host smoke test is still
required before enabling real enforcement (see docs/COMMANDS.md).
"""
import json


class Proc:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class FakeNft:
    def __init__(self):
        self.table = False
        self.chains = {}   # name -> {hook, handle}
        self.rules = []    # {chain, handle, comment, match_text}
        self.calls = []
        self._next_handle = 2

    def _handle(self):
        handle = self._next_handle
        self._next_handle += 1
        return handle

    def add_foreign_rule(self, chain, comment, match_text="ip saddr 198.51.100.1 drop"):
        rule = {"chain": chain, "handle": self._handle(),
                "comment": comment, "match_text": match_text}
        self.rules.append(rule)
        return rule

    def __call__(self, argv):
        self.calls.append(list(argv))
        assert argv[0] == "nft", argv
        args = [a for a in argv[1:] if a not in ("-j", "-a")]
        verb = args[0]
        if verb == "list":
            return self._list()
        if verb == "add" and args[1] == "table":
            self.table = True
            return Proc()
        if verb == "add" and args[1] == "chain":
            if not self.table:
                return Proc(1, stderr="Error: No such file or directory")
            name = args[4]
            hook = args[args.index("hook") + 1]
            if name in self.chains:
                return Proc(1, stderr="Error: Could not process rule: File exists")
            self.chains[name] = {"hook": hook, "handle": self._handle()}
            return Proc()
        if verb == "add" and args[1] == "rule":
            chain = args[4]
            if chain not in self.chains:
                return Proc(1, stderr="Error: No such file or directory")
            comment = args[args.index("comment") + 1] if "comment" in args else None
            match = args[5:args.index("drop")] if "drop" in args else args[5:]
            self.rules.append({
                "chain": chain, "handle": self._handle(),
                "comment": comment, "match_text": " ".join(match),
            })
            return Proc()
        if verb == "delete" and args[1] == "rule":
            chain = args[4]
            handle = int(args[args.index("handle") + 1])
            for rule in list(self.rules):
                if rule["chain"] == chain and rule["handle"] == handle:
                    self.rules.remove(rule)
                    return Proc()
            return Proc(1, stderr="Error: Could not process rule: No such file or directory")
        return Proc(1, stderr=f"fake nft: unsupported argv {argv}")

    def _list(self):
        if not self.table:
            return Proc(1, stderr=(
                "Error: No such file or directory; did you mean table "
                "'vant' in family inet?"))
        entries = [
            {"metainfo": {"version": "1.0.9", "release_name": "Old Doc Yak",
                          "json_schema_version": 1}},
            {"table": {"family": "inet", "name": "vant", "handle": 1}},
        ]
        for name, chain in self.chains.items():
            entries.append({"chain": {
                "family": "inet", "table": "vant", "name": name,
                "handle": chain["handle"], "type": "filter",
                "hook": chain["hook"], "prio": -10, "policy": "accept",
            }})
        for rule in self.rules:
            parts = rule["match_text"].split()
            expr = []
            if len(parts) >= 3 and parts[1] in ("saddr", "daddr"):
                target = parts[2]
                if "/" in target:
                    addr, prefix = target.rsplit("/", 1)
                    right = {"prefix": {"addr": addr, "len": int(prefix)}}
                else:
                    right = target
                expr.append({"match": {
                    "op": "==",
                    "left": {"payload": {"protocol": parts[0],
                                         "field": parts[1]}},
                    "right": right,
                }})
            expr.append({"drop": None})
            entry = {"rule": {
                "family": "inet", "table": "vant", "chain": rule["chain"],
                "handle": rule["handle"], "expr": expr,
            }}
            if rule["comment"]:
                entry["rule"]["comment"] = rule["comment"]
            entries.append(entry)
        return Proc(0, stdout=json.dumps({"nftables": entries}))


class FakeNetsh:
    """Stateful netsh advfirewall double (show/add/delete by name)."""

    def __init__(self):
        self.rules = {}  # name -> argv
        self.calls = []

    def __call__(self, argv):
        self.calls.append(list(argv))
        assert argv[:3] == ["netsh", "advfirewall", "firewall"], argv
        verb = argv[3]
        name_arg = next((a for a in argv if a.startswith("name=")), "")
        name = name_arg.split("=", 1)[1] if name_arg else ""
        if verb == "show":
            if name == "all":
                out = "".join(
                    f"Rule Name:                            {n}\n"
                    "----------------------------------------------------------------------\n"
                    "Enabled:                              Yes\n\n"
                    for n in self.rules)
                return Proc(0, stdout=out or "No rules match the specified criteria.\n")
            if name in self.rules:
                return Proc(0, stdout=(
                    f"Rule Name:                            {name}\n"
                    "----------------------------------------------------------------------\n"
                    "Enabled:                              Yes\n"
                    "Direction:                            In\n"
                    "Action:                               Block\n"
                    "Ok.\n"))
            return Proc(1, stdout="No rules match the specified criteria.\n")
        if verb == "add":
            # Real netsh creates duplicates; the adapter must check first.
            self.rules.setdefault(name, []).append(list(argv))
            return Proc(0, stdout="Ok.\n")
        if verb == "delete":
            if name in self.rules:
                del self.rules[name]
                return Proc(0, stdout="Deleted 1 rule(s).\nOk.\n")
            return Proc(1, stdout="No rules match the specified criteria.\n")
        return Proc(1, stdout="fake netsh: unsupported")
