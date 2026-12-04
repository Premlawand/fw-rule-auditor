# fw-rule-auditor

![tests](https://github.com/Premlawand/fw-rule-auditor/actions/workflows/tests.yml/badge.svg)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![deps](https://img.shields.io/badge/dependencies-none-brightgreen)
![license](https://img.shields.io/badge/license-MIT-green)

Firewall rule sets grow for years and nobody dares to delete anything. **fw-rule-auditor** reads a Linux `iptables-save` dump or Cisco ACLs and points out the rules that open you up and the rules that do nothing, with a fix for each.

| Check | Severity | What it means |
| --- | --- | --- |
| `ANY_ANY_ALLOW` | critical | `permit ip any any` / `-j ACCEPT` with no conditions |
| `RISKY_PORT_FROM_ANY` | medium to critical | RDP, SMB, Telnet, Redis, MongoDB, databases, VNC, SSH... reachable from any source |
| `ALL_PORTS_FROM_ANY` | high | every TCP/UDP port on a host open to any source |
| `DEFAULT_ACCEPT` | high | `INPUT` / `FORWARD` chain policy is ACCEPT |
| `SHADOWED_RULE` | high | an earlier rule with the **opposite** action already matches all of this rule's traffic, so it never fires (classic "the deny below the permit") |
| `REDUNDANT_RULE` | low | an earlier rule with the **same** action already covers it, safe to delete |
| `WIDE_SOURCE` | medium | source network bigger than a /8 |
| `NO_EXPLICIT_DENY_LOG` | info | Cisco ACL ends on the implicit deny, so drops are not logged |

Shadowing is computed properly: protocol, source and destination subnets (`subnet_of`), and port ranges must all be contained in the earlier rule. Stateful (`--ctstate`, `established`) and loopback rules are understood and not flagged as "allow all".

**Supported input**
- `iptables-save` (filter table, `-s/-d/-p/--dport/--sport/-i`, `multiport`, policies)
- Cisco IOS numbered and named extended ACLs (wildcard masks, `host`, `any`, `eq/range/gt/lt/neq`, named ports like `www`)
- Cisco ASA `access-list NAME extended` (subnet masks)

## Usage

```bash
git clone https://github.com/Premlawand/fw-rule-auditor.git && cd fw-rule-auditor
sudo iptables-save > rules.txt
python -m fw_rule_auditor rules.txt
python -m fw_rule_auditor samples/cisco-acl.txt -s high -f json
```

On [samples/iptables.rules](samples/iptables.rules):

```
== samples/iptables.rules  (iptables, 11 rules)  score 20/100  critical=1 high=4 medium=1 low=1

  [CRITICAL] RISKY_PORT_FROM_ANY  INPUT#10 (line 15)
     RDP/3389, VNC/5900 on 0.0.0.0/0 reachable from any source: -A INPUT -p tcp -m multiport --dports 3389,5900 -j ACCEPT
     fix: restrict the source to a VPN / admin subnet or bastion host

  [HIGH] DEFAULT_ACCEPT  FORWARD
     chain FORWARD has default policy ACCEPT: anything not explicitly blocked gets in
     fix: iptables -P FORWARD DROP (after allowing what you need, incl. ESTABLISHED,RELATED)

  [HIGH] DEFAULT_ACCEPT  INPUT
     chain INPUT has default policy ACCEPT: anything not explicitly blocked gets in
     fix: iptables -P INPUT DROP (after allowing what you need, incl. ESTABLISHED,RELATED)

  [HIGH] RISKY_PORT_FROM_ANY  INPUT#7 (line 12)
     MySQL/3306 on 0.0.0.0/0 reachable from any source: -A INPUT -p tcp -m tcp --dport 3306 -j ACCEPT
     fix: restrict the source to a VPN / admin subnet or bastion host

  [HIGH] SHADOWED_RULE  INPUT#9 (line 14)
     rule 9 (deny) can never match: rule 4 (permit) already matches all its traffic: -A INPUT -s 198.51.100.7/32 -p tcp -m tcp --dport 443 -j DROP
     fix: move rule 9 above rule 4 or delete it

  [MEDIUM] RISKY_PORT_FROM_ANY  INPUT#5 (line 10)
     SSH/22 on 0.0.0.0/0 reachable from any source: -A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
     fix: restrict the source to a VPN / admin subnet or bastion host

  [LOW] REDUNDANT_RULE  INPUT#6 (line 11)
     rule 6 is fully covered by rule 5 with the same action: -A INPUT -s 203.0.113.10/32 -p tcp -m tcp --dport 22 -j ACCEPT
     fix: delete rule 6
```

Exit code: `2` for critical/high, `1` for medium/low, `0` if clean, so it can run in CI against your firewall-as-code repo.

## Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT © Prem Lawand
