"""Parse iptables-save output and Cisco IOS/ASA-style extended ACLs into a common Rule model."""
from __future__ import annotations

import ipaddress
import re
import shlex
from dataclasses import dataclass, field

ANY4 = ipaddress.ip_network("0.0.0.0/0")
ALL_PORTS = ((0, 65535),)

CISCO_PORTS = {"ftp-data": 20, "ftp": 21, "ssh": 22, "telnet": 23, "smtp": 25, "domain": 53, "tftp": 69, "www": 80,
               "http": 80, "pop3": 110, "sunrpc": 111, "ntp": 123, "netbios-ns": 137, "netbios-ssn": 139,
               "imap": 143, "snmp": 161, "bgp": 179, "ldap": 389, "https": 443, "smb": 445, "syslog": 514,
               "ldaps": 636, "ms-sql": 1433, "mysql": 3306, "rdp": 3389, "postgres": 5432, "vnc": 5900}


@dataclass
class Rule:
    table: str              # iptables chain or ACL name
    index: int              # 1-based position inside the chain / ACL
    action: str             # "permit" | "deny" | "other"
    proto: str = "any"      # any | tcp | udp | icmp | <name>
    src: ipaddress.IPv4Network = ANY4
    dst: ipaddress.IPv4Network = ANY4
    sports: tuple = ALL_PORTS
    dports: tuple = ALL_PORTS
    iface: str = ""
    extra: str = ""         # conditions we do not model (state, established, limit...) -> excluded from coverage
    line: int = 0
    raw: str = ""
    target: str = ""

    @property
    def any_ports(self) -> bool:
        return self.dports == ALL_PORTS

    def covers(self, other: "Rule") -> bool:
        """True if every packet matched by `other` is also matched by self."""
        if self.extra and self.extra != other.extra:
            return False
        if self.iface and self.iface != other.iface:
            return False
        if self.proto != "any" and self.proto != other.proto:
            return False
        if not (other.src.subnet_of(self.src) and other.dst.subnet_of(self.dst)):
            return False
        if self.proto in ("tcp", "udp") or (self.proto == "any" and other.proto in ("tcp", "udp")):
            return _ports_in(other.dports, self.dports) and _ports_in(other.sports, self.sports)
        return True


@dataclass
class Ruleset:
    kind: str
    rules: list = field(default_factory=list)
    policies: dict = field(default_factory=dict)  # chain -> default policy (iptables)


def _ports_in(inner, outer) -> bool:
    return all(any(o[0] <= a and b <= o[1] for o in outer) for a, b in inner)


def _net(text: str) -> ipaddress.IPv4Network:
    neg = text.startswith("!")
    if neg:
        raise ValueError("negated address")
    return ipaddress.ip_network(text, strict=False)


def _ports(spec: str) -> tuple:
    out = []
    for part in spec.split(","):
        a, _, b = part.partition(":")
        lo = int(a) if a else 0
        hi = int(b) if b else (65535 if _ else lo)
        out.append((lo, hi))
    return tuple(out)


# ------------------------------------------------------------------ iptables-save

def parse_iptables(text: str) -> Ruleset:
    rs = Ruleset("iptables")
    table = "filter"
    counters: dict[str, int] = {}
    for ln, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if line.startswith("*"):
            table = line[1:]
            continue
        if table != "filter" or not line or line.startswith("#") or line == "COMMIT":
            continue
        if line.startswith(":"):
            chain, policy = line[1:].split()[:2]
            if policy != "-":
                rs.policies[chain] = policy
            continue
        if not line.startswith("-A "):
            continue
        tok = shlex.split(line)
        chain = tok[1]
        counters[chain] = counters.get(chain, 0) + 1
        r = Rule(chain, counters[chain], "other", line=ln, raw=line)
        extra = []
        i = 2
        while i < len(tok):
            t = tok[i]
            nxt = tok[i + 1] if i + 1 < len(tok) else ""
            if t in ("-s", "--source"):
                r.src = _net(nxt); i += 2
            elif t in ("-d", "--destination"):
                r.dst = _net(nxt); i += 2
            elif t in ("-p", "--protocol"):
                r.proto = "any" if nxt == "all" else nxt.lower(); i += 2
            elif t in ("--dport", "--destination-port", "--dports"):
                r.dports = _ports(nxt); i += 2
            elif t in ("--sport", "--source-port", "--sports"):
                r.sports = _ports(nxt); i += 2
            elif t in ("-i", "--in-interface"):
                r.iface = nxt; i += 2
            elif t in ("-j", "--jump"):
                r.target = nxt
                r.action = {"ACCEPT": "permit", "DROP": "deny", "REJECT": "deny"}.get(nxt, "other")
                i += 2
                while i < len(tok) and not tok[i].startswith("-"):
                    i += 1
                while i < len(tok) and tok[i].startswith("--") and tok[i] not in ("--dport", "--sport"):
                    i += 2  # target options like --reject-with
            elif t == "-m":
                if nxt not in ("tcp", "udp", "multiport", "comment"):
                    extra.append(nxt)
                i += 2
            elif t == "--comment":
                i += 2
            elif t.startswith("-"):
                extra.append(f"{t} {nxt}" if nxt and not nxt.startswith("-") else t)
                i += 2 if nxt and not nxt.startswith("-") else 1
            else:
                i += 1
        r.extra = " ".join(extra)
        rs.rules.append(r)
    return rs


# ------------------------------------------------------------------ Cisco extended ACLs

def _cisco_addr(tok: list, i: int, asa: bool = False):
    t = tok[i].lower()
    if t == "any":
        return ANY4, i + 1
    if t == "host":
        return ipaddress.ip_network(tok[i + 1] + "/32"), i + 2
    if t in ("object", "object-group", "addrgroup"):
        raise ValueError("object groups are not supported")
    ip, mask = tok[i], int(ipaddress.ip_address(tok[i + 1]))
    if asa:  # ASA uses a subnet mask: 255.255.255.0
        inv = mask ^ 0xFFFFFFFF
        if inv & (inv + 1):
            raise ValueError(f"non-contiguous netmask {tok[i + 1]}")
        prefix = 32 - inv.bit_length()
    else:    # IOS uses a wildcard mask: 0.0.0.255
        if mask & (mask + 1):
            raise ValueError(f"non-contiguous wildcard {tok[i + 1]} is not supported")
        prefix = 32 - mask.bit_length()
    return ipaddress.ip_network(f"{ip}/{prefix}", strict=False), i + 2


def _cisco_port(tok: list, i: int):
    if i >= len(tok):
        return ALL_PORTS, i, ""
    op = tok[i].lower()

    def num(x):
        return int(x) if x.isdigit() else CISCO_PORTS[x.lower()]

    if op == "eq":
        vals, j = [], i + 1
        while j < len(tok) and (tok[j].isdigit() or tok[j].lower() in CISCO_PORTS):
            vals.append((num(tok[j]),) * 2)
            j += 1
        return tuple(vals), j, ""
    if op == "range":
        return ((num(tok[i + 1]), num(tok[i + 2])),), i + 3, ""
    if op == "gt":
        return ((num(tok[i + 1]) + 1, 65535),), i + 2, ""
    if op == "lt":
        return ((0, num(tok[i + 1]) - 1),), i + 2, ""
    if op == "neq":
        n = num(tok[i + 1])
        return ((0, n - 1), (n + 1, 65535)), i + 2, ""
    return ALL_PORTS, i, ""


def parse_cisco(text: str) -> Ruleset:
    rs = Ruleset("cisco")
    current = None
    counters: dict[str, int] = {}
    for ln, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("!"):
            continue
        m = re.match(r"ip access-list (?:extended )?(\S+)$", line, re.I)
        if m:
            current = m.group(1)
            continue
        tok = line.split()
        asa = False
        if tok[0].lower() == "access-list":
            name, tok = tok[1], tok[2:]
            if tok and tok[0].lower() == "extended":
                tok, asa = tok[1:], True
        elif current and (raw[:1].isspace() or tok[0].lower() in ("permit", "deny") or tok[0].isdigit()):
            name = current
            if tok[0].isdigit():
                tok = tok[1:]
        else:
            current = None
            continue
        if not tok or tok[0].lower() not in ("permit", "deny"):
            continue
        action, proto = tok[0].lower(), tok[1].lower()
        counters[name] = counters.get(name, 0) + 1
        r = Rule(name, counters[name], action, "any" if proto == "ip" else proto, line=ln, raw=line)
        i = 2
        r.src, i = _cisco_addr(tok, i, asa)
        if r.proto in ("tcp", "udp"):
            r.sports, i, _ = _cisco_port(tok, i)
        r.dst, i = _cisco_addr(tok, i, asa)
        if r.proto in ("tcp", "udp"):
            r.dports, i, _ = _cisco_port(tok, i)
        rest = [t.lower() for t in tok[i:] if t.lower() not in ("log", "log-input")]
        r.extra = " ".join(rest)
        rs.rules.append(r)
    return rs


def detect_format(text: str) -> str:
    if re.search(r"^(\*filter|:INPUT|-A \S+)", text, re.M):
        return "iptables"
    if re.search(r"^\s*(access-list|ip access-list)", text, re.M | re.I):
        return "cisco"
    raise ValueError("could not detect format (expected iptables-save output or Cisco ACLs)")


def parse(text: str, fmt: str = "auto") -> Ruleset:
    fmt = detect_format(text) if fmt == "auto" else fmt
    return parse_iptables(text) if fmt == "iptables" else parse_cisco(text)
