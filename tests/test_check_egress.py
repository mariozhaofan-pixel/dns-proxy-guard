"""Offline gate checks. All addresses, credentials and subscriptions are synthetic."""

import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "check_egress.py"
sys.path.insert(0, str(SCRIPT.parent))
try:
    from check_egress import assess
finally:
    sys.path.pop(0)


GROUP = "PRIVATE_GROUP"
NODE = "PRIVATE_NODE"


def select(name, *members):
    return {"name": name, "type": "select", "proxies": list(members)}


def profile(group=GROUP):
    return {
        "proxies": [
            {"name": NODE, "type": "ss", "server": "192.0.2.44", "port": 443,
             "cipher": "aes-128-gcm", "password": "PRIVATE_PASSWORD", "udp": True}
        ],
        "proxy-groups": [select(group, NODE), select("国内", "DIRECT")],
        "dns": {
            "enable": True,
            "nameserver": ["https://1.1.1.1/dns-query#" + group],
            "default-nameserver": ["tls://1.1.1.1"],
        },
    }


class GateTests(unittest.TestCase):
    def check(self, config, status, *codes, group=GROUP, follow=()):
        before = copy.deepcopy(config)
        report = assess(config, group, follow)
        self.assertEqual(config, before)
        self.assertEqual(report["status"], status, report)
        self.assertIsInstance(report["counts"], dict)
        self.assertIsInstance(report["findings"], list)
        for code in codes:
            self.assertIn(code, report["findings"])
        self.assert_redacted(json.dumps(report, ensure_ascii=False))
        return report

    def assert_redacted(self, text):
        for marker in ("PRIVATE_", "192.0.2.44", "subscription.example", "node.example"):
            self.assertNotIn(marker, text)

    def test_subscription_names_and_unrelated_direct(self):
        for name in ("出口选择", "Other Provider", "🚀 新线路"):
            with self.subTest(name=name):
                self.check(profile(name), "candidate", group=name)
                self.check(profile(name), "blocked", "group_missing")

    def test_nested_routes_include_unselected_members(self):
        for member, code in (("DIRECT", "direct_path"), (GROUP, "group_cycle"),
                             ("PRIVATE_MISSING", "member_missing")):
            with self.subTest(member=member):
                config = profile()
                groups = config["proxy-groups"]
                groups[0]["proxies"].append("自动")
                groups.append(select("自动", NODE, member))
                self.check(config, "blocked", code)

    def test_nested_udp(self):
        config = profile()
        groups = config["proxy-groups"]
        groups[0]["proxies"] = ["自动"]
        groups.append(select("自动", NODE))
        node = config["proxies"][0]
        node["udp"] = False
        self.check(config, "blocked", "udp_disabled")
        del node["udp"]
        self.check(config, "review", "udp_unknown")

    def test_dialer_to_named_direct_proxy(self):
        config = profile()
        config["proxies"].append({"name": "PRIVATE_BYPASS", "type": "direct"})
        config["proxies"][0]["dialer-proxy"] = "PRIVATE_BYPASS"
        self.check(config, "blocked", "direct_path")

    def test_group_disables_udp_for_supported_node(self):
        config = profile()
        config["proxy-groups"][0]["disable-udp"] = True
        self.check(config, "blocked", "udp_disabled")

    def test_dynamic_provider_and_block_precedence(self):
        config = profile()
        config["proxy-providers"] = {
            "PRIVATE_PROVIDER": {"type": "http", "url": "https://subscription.example/?token=PRIVATE_TOKEN"}
        }
        group = config["proxy-groups"][0]
        group["use"] = ["PRIVATE_PROVIDER"]
        self.check(config, "review", "dynamic_provider")
        group["proxies"].append("DIRECT")
        self.check(config, "blocked", "direct_path")

    def test_bootstrap_and_hosts_chain(self):
        config = profile()
        config["proxies"][0]["server"] = "node.example"
        self.check(config, "blocked", "bootstrap_cycle")
        config["hosts"] = {"node.example": "alias.example", "alias.example": "192.0.2.44"}
        self.check(config, "candidate")
        config["hosts"]["alias.example"] = "node.example"
        self.check(config, "blocked", "bootstrap_cycle")

    def test_malformed_ip_brackets_require_review(self):
        config = profile()
        config["proxies"][0]["server"] = "[192.0.2.44["
        self.check(config, "review", "bootstrap_unknown")

    def test_static_hosts_may_not_override_proxy_resolver(self):
        config = profile()
        config["proxies"][0]["server"] = "node.example"
        config["hosts"] = {"node.example": "192.0.2.44"}
        config["dns"]["proxy-server-nameserver"] = config["dns"]["nameserver"].copy()
        self.check(config, "review", "bootstrap_unknown")

    def test_ambiguous_group(self):
        config = profile()
        config["proxy-groups"].append(select(GROUP, NODE))
        self.check(config, "blocked", "duplicate_name")
        config = profile()
        config["proxy-groups"][0]["proxies"] = []
        self.check(config, "blocked", "empty_group")

    def test_independent_bootstrap(self):
        config = profile()
        config["proxies"][0]["server"] = "node.example"
        dns = config["dns"]
        dns["proxy-server-nameserver"] = ["tls://1.0.0.1"]
        self.check(config, "candidate")
        dns["proxy-server-nameserver"] = dns["nameserver"].copy()
        self.check(config, "blocked", "bootstrap_cycle")
        del dns["proxy-server-nameserver"]
        dns["nameserver-policy"] = {"node.example": ["tls://1.0.0.1"]}
        self.check(config, "candidate")

    def test_optional_follow_cannot_select_a_sibling_node(self):
        config = profile()
        config["proxy-groups"].extend([select("影音", GROUP), select("聊天", GROUP, NODE)])
        self.check(config, "candidate", follow=("影音",))
        self.check(config, "blocked", "follow_mismatch", follow=("影音", "聊天"))

    def test_follow_options_require_review(self):
        for key, value, code in (("disable-udp", "true", "udp_unknown"),
                                 ("exclude-type", "select", "filtered_group")):
            with self.subTest(key=key):
                config = profile()
                follower = select("影音", GROUP)
                follower[key] = value
                config["proxy-groups"].append(follower)
                self.check(config, "review", code, follow=("影音",))

    def test_normalized_hosts_conflict_in_either_order(self):
        for first, last in (("node.example", "NODE.example."), ("NODE.example.", "node.example")):
            with self.subTest(first=first):
                config = profile()
                config["proxies"][0]["server"] = "node.example"
                config["hosts"] = {first: "alias.example", last: "other.example",
                                   "alias.example": "192.0.2.44", "other.example": "192.0.2.45"}
                self.check(config, "blocked", "hosts_conflict")

    def test_proxy_resolver_and_ordinary_policy_precedence(self):
        config = profile()
        config["proxies"][0]["server"] = "node.example"
        dns = config["dns"]
        dns["proxy-server-nameserver"] = ["https://1.0.0.1/dns-query"]
        dns["nameserver-policy"] = {"node.example": dns["nameserver"].copy()}
        result = self.check(config, "review", "bootstrap_unknown")
        self.assertNotIn("bootstrap_cycle", result["findings"])

    def test_loopback_resolver_requires_complete_alias_coverage(self):
        config = profile()
        config["proxies"][0]["server"] = "node.example"
        config["hosts"] = {"node.example": "alias.example"}
        dns = config["dns"]
        dns["listen"] = "0.0.0.0:1053"
        dns["proxy-server-nameserver"] = ["udp://127.0.0.1:1053"]
        policies = {"node.example": ["https://1.0.0.1/dns-query"],
                    "alias.example": ["https://1.1.1.1/dns-query"]}
        dns["nameserver-policy"] = policies
        result = self.check(config, "review", "bootstrap_loopback")
        self.assertNotIn("dns_plain", result["findings"])
        self.assertNotIn("bootstrap_cycle", result["findings"])
        for missing in policies:
            with self.subTest(missing=missing):
                dns["nameserver-policy"] = {k: v for k, v in policies.items() if k != missing}
                self.check(config, "blocked", "bootstrap_cycle")
        dns["nameserver-policy"] = policies
        for endpoint in ("udp://192.0.2.53:1053", "udp://127.0.0.1:2053"):
            with self.subTest(endpoint=endpoint):
                dns["proxy-server-nameserver"] = [endpoint]
                result = self.check(config, "blocked", "dns_plain")
                self.assertNotIn("bootstrap_loopback", result["findings"])

    def test_dns_paths(self):
        for key, value, code in (
            ("fallback", "https://1.0.0.1/dns-query", "dns_route"),
            ("nameserver", "system", "dns_system"),
            ("fallback", "8.8.8.8", "dns_plain"),
            ("default-nameserver", "8.8.4.4", "dns_plain"),
            ("nameserver", "https://1.0.0.1/dns-query#国内", "dns_route"),
        ):
            with self.subTest(key=key, value=value):
                config = profile()
                config["dns"][key] = [value]
                self.check(config, "blocked", code)

    def test_disabled_or_missing_dns(self):
        config = profile()
        config["dns"]["enable"] = False
        self.check(config, "blocked", "dns_disabled")
        config["dns"]["enable"] = True
        del config["dns"]["nameserver"]
        self.check(config, "blocked", "dns_missing")

    def test_encrypted_domestic_policy_needs_review(self):
        config = profile()
        config["dns"]["nameserver-policy"] = {"geosite:cn": ["https://223.5.5.5/dns-query#DIRECT"]}
        self.check(config, "review", "dns_policy")

    def cli(self, data, expected, *args):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "PRIVATE_FILE.yaml"
            path.write_bytes(data)
            result = subprocess.run(
                [sys.executable, "-B", str(SCRIPT), str(path), "--group", GROUP, *args],
                capture_output=True, timeout=10, encoding="utf-8",
            )
            self.assertEqual(path.read_bytes(), data)
        self.assert_redacted(result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(result.returncode, expected, result.stdout)
        return json.loads(result.stdout)

    def test_cli_status_and_repeated_follow(self):
        config = profile()
        config["proxy-groups"].extend([select("A", NODE), select("B", GROUP)])
        data = json.dumps(config).encode()
        self.assertEqual(self.cli(data, 0)["status"], "candidate")
        report = self.cli(data, 1, "--follow", "A", "--follow", "B")
        self.assertEqual(report["status"], "blocked")
        self.assertIn("follow_mismatch", report["findings"])
        del config["proxies"][0]["udp"]
        self.assertEqual(self.cli(json.dumps(config).encode(), 1)["status"], "review")

    def test_cli_invalid_yaml(self):
        report = self.cli(b"secret: [PRIVATE_INVALID\n", 2)
        self.assertEqual(report["status"], "error")
        self.assertIn("input_error", report["findings"])


if __name__ == "__main__":
    unittest.main()
