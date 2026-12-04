import ipaddress
import os
import unittest

from fw_rule_auditor.core import audit
from fw_rule_auditor.parsers import detect_format, parse, parse_cisco, parse_iptables

S = os.path.join(os.path.dirname(__file__), "..", "samples")


def read(name):
    with open(os.path.join(S, name), encoding="utf-8") as f:
        return f.read()


def checks(text):
    return [(i.check, i.table, i.rule) for i in audit(parse(text))]


class SampleTests(unittest.TestCase):
    def test_iptables_sample(self):
        c = checks(read("iptables.rules"))
        self.assertIn(("DEFAULT_ACCEPT", "INPUT", 0), c)
        self.assertIn(("SHADOWED_RULE", "INPUT", 9), c)
        self.assertIn(("REDUNDANT_RULE", "INPUT", 6), c)
        self.assertIn(("RISKY_PORT_FROM_ANY", "INPUT", 10), c)
        # loopback and ESTABLISHED rules are not reported as any/any
        self.assertNotIn("ANY_ANY_ALLOW", [x[0] for x in c])

    def test_cisco_sample(self):
        c = checks(read("cisco-acl.txt"))
        self.assertIn(("ANY_ANY_ALLOW", "OUTSIDE-IN", 7), c)
        self.assertIn(("SHADOWED_RULE", "OUTSIDE-IN", 4), c)
        self.assertIn(("REDUNDANT_RULE", "110", 2), c)
        self.assertIn(("RISKY_PORT_FROM_ANY", "DMZ-IN", 2), c)
        self.assertIn(("WIDE_SOURCE", "OUTSIDE-IN", 6), c)


class ParserTests(unittest.TestCase):
    def test_wildcard_vs_netmask(self):
        ios = parse_cisco("access-list 1 permit tcp 10.1.0.0 0.0.255.255 any eq 22\n").rules[0]
        asa = parse_cisco("access-list X extended permit tcp 10.1.0.0 255.255.0.0 any eq 22\n").rules[0]
        self.assertEqual(ios.src, ipaddress.ip_network("10.1.0.0/16"))
        self.assertEqual(asa.src, ipaddress.ip_network("10.1.0.0/16"))

    def test_named_ports_and_range(self):
        r = parse_cisco("ip access-list extended A\n permit tcp any any range 8000 8080\n permit tcp any any eq www https\n").rules
        self.assertEqual(r[0].dports, ((8000, 8080),))
        self.assertEqual(r[1].dports, ((80, 80), (443, 443)))

    def test_iptables_multiport_and_policy(self):
        rs = parse_iptables("*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp -m multiport --dports 80,8000:8100 -j ACCEPT\nCOMMIT\n")
        self.assertEqual(rs.policies["INPUT"], "DROP")
        self.assertEqual(rs.rules[0].dports, ((80, 80), (8000, 8100)))

    def test_clean_ruleset(self):
        text = ("*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n-A INPUT -i lo -j ACCEPT\n"
                "-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n"
                "-A INPUT -p tcp --dport 443 -j ACCEPT\n-A INPUT -s 10.8.0.0/24 -p tcp --dport 22 -j ACCEPT\nCOMMIT\n")
        self.assertEqual(audit(parse(text)), [])

    def test_detect_format(self):
        self.assertEqual(detect_format(read("iptables.rules")), "iptables")
        self.assertEqual(detect_format(read("cisco-acl.txt")), "cisco")
        with self.assertRaises(ValueError):
            detect_format("hello")


if __name__ == "__main__":
    unittest.main()
