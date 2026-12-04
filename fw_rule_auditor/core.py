"""Audit checks over a parsed Ruleset."""
from __future__ import annotations

from dataclasses import asdict, dataclass

from .parsers import ANY4, Ruleset

RISKY_PORTS = {
    21: ("FTP", "high"), 23: ("Telnet", "critical"), 135: ("MS-RPC", "high"), 139: ("NetBIOS", "high"),
    445: ("SMB", "critical"), 1433: ("MS-SQL", "high"), 3306: ("MySQL", "high"), 3389: ("RDP", "critical"),
    5432: ("PostgreSQL", "high"), 5900: ("VNC", "high"), 6379: ("Redis", "critical"), 9200: ("Elasticsearch", "high"),
    11211: ("Memcached", "high"), 27017: ("MongoDB", "critical"), 161: ("SNMP", "high"), 2375: ("Docker API", "critical"),
    22: ("SSH", "medium"),
}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Issue:
    check: str
    severity: str
    table: str
    rule: int
    line: int
    detail: str
    fix: str

    def to_dict(self):
        return asdict(self)


def _ports_hit(dports):
    hits = []
    for port, (name, sev) in RISKY_PORTS.items():
        if any(lo <= port <= hi for lo, hi in dports):
            hits.append((port, name, sev))
    return hits


def audit(rs: Ruleset, wide_prefix: int = 8) -> list[Issue]:
    issues: list[Issue] = []

    for chain in ("INPUT", "FORWARD"):
        if rs.policies.get(chain) == "ACCEPT":
            issues.append(Issue("DEFAULT_ACCEPT", "high", chain, 0, 0,
                                f"chain {chain} has default policy ACCEPT: anything not explicitly blocked gets in",
                                f"iptables -P {chain} DROP (after allowing what you need, incl. ESTABLISHED,RELATED)"))

    tables: dict[str, list] = {}
    for r in rs.rules:
        tables.setdefault(r.table, []).append(r)

    for table, rules in tables.items():
        for j, r in enumerate(rules):
            if r.action != "permit":
                pass
            elif r.extra or r.iface == "lo":
                pass  # stateful / loopback rules are expected to be broad
            elif r.src == ANY4 and r.dst == ANY4 and r.proto == "any":
                issues.append(Issue("ANY_ANY_ALLOW", "critical", table, r.index, r.line,
                                    f"permits all protocols from any source to any destination: {r.raw}",
                                    "replace with explicit permits for the services that are needed"))
            else:
                if r.src == ANY4 and r.proto in ("tcp", "udp", "any"):
                    hits = _ports_hit(r.dports)
                    if r.any_ports and r.proto != "any":
                        issues.append(Issue("ALL_PORTS_FROM_ANY", "high", table, r.index, r.line,
                                            f"every {r.proto.upper()} port on {r.dst} is open to the internet: {r.raw}",
                                            "limit to the specific ports that must be public"))
                    elif hits and not r.any_ports:
                        worst = min(hits, key=lambda h: SEV_ORDER[h[2]])
                        names = ", ".join(f"{n}/{p}" for p, n, _ in hits)
                        issues.append(Issue("RISKY_PORT_FROM_ANY", worst[2], table, r.index, r.line,
                                            f"{names} on {r.dst} reachable from any source: {r.raw}",
                                            "restrict the source to a VPN / admin subnet or bastion host"))
                if r.src != ANY4 and r.src.prefixlen < wide_prefix:
                    issues.append(Issue("WIDE_SOURCE", "medium", table, r.index, r.line,
                                        f"source {r.src} covers {r.src.num_addresses:,} addresses: {r.raw}",
                                        "narrow the source network"))

            # shadowing / redundancy against every earlier rule in the same chain/ACL
            if r.action == "other":
                continue
            for earlier in rules[:j]:
                if earlier.action == "other" or not earlier.covers(r):
                    continue
                if earlier.action != r.action:
                    issues.append(Issue("SHADOWED_RULE", "high", table, r.index, r.line,
                                        f"rule {r.index} ({r.action}) can never match: rule {earlier.index} "
                                        f"({earlier.action}) already matches all its traffic: {r.raw}",
                                        f"move rule {r.index} above rule {earlier.index} or delete it"))
                else:
                    issues.append(Issue("REDUNDANT_RULE", "low", table, r.index, r.line,
                                        f"rule {r.index} is fully covered by rule {earlier.index} with the same action: {r.raw}",
                                        f"delete rule {r.index}"))
                break

        if rs.kind == "cisco" and rules and not (rules[-1].action == "deny" and rules[-1].src == ANY4 and rules[-1].dst == ANY4):
            issues.append(Issue("NO_EXPLICIT_DENY_LOG", "info", table, 0, 0,
                                "ACL relies on the implicit deny, so dropped traffic is not counted or logged",
                                "add 'deny ip any any log' as the last entry"))

    issues.sort(key=lambda i: (SEV_ORDER[i.severity], i.table, i.rule))
    return issues


def score(issues: list[Issue]) -> int:
    weights = {"critical": 25, "high": 12, "medium": 5, "low": 2, "info": 0}
    return max(0, 100 - sum(weights[i.severity] for i in issues))
