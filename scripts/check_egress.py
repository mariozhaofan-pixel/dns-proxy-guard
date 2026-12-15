#!/usr/bin/env python3
"""Offline static egress triage. A candidate still requires live verification."""

import argparse
import ipaddress
import json
import sys
from pathlib import Path
from urllib.parse import unquote, urlsplit

if __package__:
    from .audit_mihomo import load_config
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    try:
        from audit_mihomo import load_config
    finally:
        sys.path.pop(0)


def _ip(value):
    try:
        if "[" in value or "]" in value:
            if not (value.startswith("[") and value.endswith("]") and
                    value.count("[") == value.count("]") == 1):
                return False
            return ipaddress.ip_address(value[1:-1]).version == 6
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _items(value):
    return value if isinstance(value, list) else [value]


def _dynamic(item):
    return any(item.get(k) for k in (
        "use", "include-all", "include-all-proxies", "include-all-providers"
    ))


def _key(value):
    return value.lower().rstrip(".")


def _check_udp(item, blocked, review):
    if item.get("disable-udp") is True or item.get("udp") is False:
        blocked.add("udp_disabled")
    if any(not isinstance(item.get(k, False), bool) for k in ("udp", "disable-udp")):
        review.add("udp_unknown")
    if any(item.get(k) for k in ("filter", "exclude-filter", "exclude-type")):
        review.add("filtered_group")


def _same_listener(raw, listen):
    if not isinstance(listen, str) or not isinstance(raw, str):
        return False
    try:
        target = urlsplit(raw if "://" in raw else "udp://" + raw)
        local = urlsplit("//" + listen)
        addr = ipaddress.ip_address(target.hostname)
        return (target.scheme == "udp" and addr.is_loopback and
                target.port is not None and target.port > 0 and target.port == local.port
                and local.hostname in (target.hostname, "0.0.0.0" if addr.version == 4 else "::")
                and not any((target.path, target.username, target.query, target.fragment)))
    except (TypeError, ValueError):
        return False


def _independent_doh(raw):
    if not isinstance(raw, str):
        return False
    try:
        url = urlsplit(raw)
        return (url.scheme == "https" and _ip(url.hostname or "") and url.port != 0
                and not url.username and url.fragment.upper() in ("", "DIRECT"))
    except ValueError:
        return False


def assess(config, group, follow=()):
    if not isinstance(config, dict) or not isinstance(group, str) or not group.strip():
        raise ValueError("input_error")
    blocked, review = set(), set()
    groups, nodes = {}, {}
    for key, table in (("proxy-groups", groups), ("proxies", nodes)):
        entries = config.get(key, [])
        if not isinstance(entries, list):
            raise ValueError("input_error")
        for entry in entries:
            name = entry.get("name") if isinstance(entry, dict) else None
            if not isinstance(name, str) or not name:
                raise ValueError("input_error")
            if name in groups or name in nodes:
                blocked.add("duplicate_name")
            table[name] = entry

    follow = set(follow)
    for name in follow:
        item = groups.get(name, {})
        if name == group or item.get("proxies") != [group] or _dynamic(item):
            blocked.add("follow_mismatch")
        _check_udp(item, blocked, review)
        if item.get("type") != "select" or item.get("filter") or item.get("exclude-filter"):
            review.add("follow_unknown")

    active, done, servers = set(), set(), set()
    if group not in groups:
        blocked.add("group_missing")
    stack = [(group, False)]
    while stack:
        name, closing = stack.pop()
        if not isinstance(name, str):
            raise ValueError("input_error")
        if closing:
            active.remove(name)
            done.add(name)
            continue
        if name.upper() in ("DIRECT", "PASS", "COMPATIBLE", "GLOBAL"):
            blocked.add("direct_path")
            continue
        if name in active:
            blocked.add("group_cycle")
            continue
        if name in done:
            continue
        item = groups.get(name, nodes.get(name))
        if item is None:
            blocked.add("member_missing")
            continue
        active.add(name)
        stack.append((name, True))
        kind = str(item.get("type", "")).lower()
        if kind in ("direct", "pass", "compatible"):
            blocked.add("direct_path")
        _check_udp(item, blocked, review)
        if item.get("dialer-proxy"):
            stack.append((item["dialer-proxy"], False))
        if name in groups:
            if kind not in ("select", "url-test", "fallback", "load-balance"):
                review.add("unknown_type")
            members = item.get("proxies", [])
            if not isinstance(members, list):
                raise ValueError("input_error")
            if _dynamic(item):
                review.add("dynamic_provider")
            elif not members:
                blocked.add("empty_group")
            stack.extend((member, False) for member in members)
        else:
            if kind not in ("ss", "ssr", "vmess", "vless", "trojan", "socks5",
                            "hysteria", "hysteria2", "tuic", "wireguard", "snell"):
                review.add("unknown_type")
            if item.get("udp") is not True and item.get("udp") is not False:
                review.add("udp_unknown")
            server = item.get("server")
            if not isinstance(server, str) or not server.strip():
                review.add("bootstrap_unknown")
            elif not _ip(server):
                servers.add(_key(server))

    dns = config.get("dns", {})
    if not isinstance(dns, dict):
        raise ValueError("input_error")
    if dns.get("enable") is not True:
        blocked.add("dns_disabled")
    if not dns.get("nameserver"):
        blocked.add("dns_missing")
    if not dns.get("default-nameserver"):
        review.add("bootstrap_unknown")
    if dns.get("respect-rules"):
        review.add("dns_unknown")
    hosts = config.get("hosts", {}) if dns.get("use-hosts", True) else {}
    policies = dns.get("nameserver-policy", {})
    if not isinstance(hosts, dict) or not isinstance(policies, dict):
        raise ValueError("input_error")
    normalized_hosts = {}
    for key, value in hosts.items():
        name = _key(key)
        if name in normalized_hosts and normalized_hosts[name] != value:
            blocked.add("hosts_conflict")
        else:
            normalized_hosts[name] = value
    hosts = normalized_hosts
    aliases, unresolved, unresolved_chain = set(), set(), set()
    for server in servers:
        seen = set()
        while not _ip(server):
            if "[" in server or "]" in server:
                review.add("bootstrap_unknown")
                break
            if server in seen:
                blocked.add("bootstrap_cycle")
                break
            if len(seen) >= 64:
                review.add("bootstrap_unknown")
                break
            seen.add(server)
            aliases.add(server)
            if server not in hosts:
                unresolved.add(server)
                unresolved_chain.update(seen)
                break
            targets = _items(hosts[server])
            if targets and all(isinstance(x, str) and _ip(x) for x in targets):
                break
            if len(targets) != 1 or not isinstance(targets[0], str) or not targets[0]:
                review.add("bootstrap_unknown")
                break
            server = _key(targets[0])

    routes = {group} | follow
    # A resolver bound to an unlisted group may also need the selected exit.
    dependents = set(routes)
    parents = {}
    for label, entry in groups.items():
        for child in _items(entry.get("proxies", [])):
            if isinstance(child, str):
                parents.setdefault(child, []).append(label)
    pending = list(routes)
    while pending:
        for parent in parents.get(pending.pop(), ()):
            if parent not in dependents:
                dependents.add(parent)
                pending.append(parent)
    exact = {}
    count = 0

    def inspect(values, role):
        nonlocal count
        bound = False
        for raw in _items(values):
            count += 1
            if not isinstance(raw, str) or not raw.strip():
                review.add("dns_unknown")
                continue
            base, _, fragment = raw.strip().partition("#")
            tags = [unquote(s) for s in fragment.split("&") if s]
            via = any(tag in routes for tag in tags)
            bound |= any(tag in dependents for tag in tags)
            if any(tag not in routes and tag.upper() != "DIRECT" and
                   not tag.startswith(("h3=", "ecs=")) for tag in tags):
                review.add("dns_unknown")
            if via and any(tag.upper() == "DIRECT" for tag in tags):
                blocked.add("dns_route")
            if role == "main" and not via:
                if dns.get("respect-rules") and not tags:
                    review.add("dns_unknown")
                else:
                    blocked.add("dns_route")
            if role == "policy" and not via:
                review.add("dns_policy")
            scheme = base.lower().split("://", 1)[0]
            if scheme in ("system", "dhcp", "systemd-resolved", "systemd"):
                blocked.add("dns_system")
            elif scheme in ("udp", "tcp", "http") or _ip(base):
                blocked.add("dns_plain")
            else:
                try:
                    url = urlsplit(base if "://" in base else "//" + base)
                    host = url.hostname
                    port = url.port
                    if not host or port == 0 or any(c.isspace() for c in base):
                        review.add("dns_unknown")
                    elif "://" not in base and _ip(host):
                        blocked.add("dns_plain")
                    elif scheme not in ("https", "tls", "quic"):
                        review.add("dns_unknown")
                    elif role in ("default", "bootstrap") and not _ip(host):
                        review.add("bootstrap_unknown")
                    elif _key(host) in aliases and not _ip(host):
                        review.add("bootstrap_unknown")
                except ValueError:
                    review.add("dns_unknown")
        return bound

    main_bound = inspect(dns.get("nameserver", []), "main")
    main_bound |= inspect(dns.get("fallback", []), "main")
    default_bound = inspect(dns.get("default-nameserver", []), "default")
    proxy = _items(dns.get("proxy-server-nameserver", []))
    loopback = [raw for raw in proxy if _same_listener(raw, dns.get("listen"))]
    proxy_bound = inspect([raw for raw in proxy if not _same_listener(raw, dns.get("listen"))],
                          "bootstrap")
    count += len(loopback)
    independent = set()
    inspect(dns.get("direct-nameserver", []), "direct")
    for pattern, values in policies.items():
        name = _key(pattern)
        if name in exact:
            review.add("dns_unknown")
            independent.discard(name)
        elif values and all(_independent_doh(raw) for raw in _items(values)):
            independent.add(name)
        bound = inspect(values, "bootstrap" if name in aliases else "policy")
        exact[name] = bound or exact.get(name, False)
        if not values:
            review.add("dns_unknown")
    if dns.get("proxy-server-nameserver-policy"):
        review.add("bootstrap_unknown")
        extra = dns["proxy-server-nameserver-policy"]
        if isinstance(extra, dict):
            for values in extra.values():
                inspect(values, "policy")
    if default_bound:
        review.add("bootstrap_unknown")
    if loopback:
        review.add("bootstrap_loopback")
        if not unresolved_chain.issubset(independent):
            if main_bound or any(exact.get(name) for name in unresolved_chain):
                blocked.add("bootstrap_cycle")
            else:
                blocked.add("dns_plain")
    if any(exact.get(name) for name in unresolved_chain):
        if proxy and not loopback:
            review.add("bootstrap_unknown")
        else:
            blocked.add("bootstrap_cycle")
    # A hosts answer may not be used by every resolver path at runtime.
    if proxy_bound and servers and not unresolved:
        review.add("bootstrap_unknown")
    for name in unresolved:
        if proxy_bound:
            blocked.add("bootstrap_cycle")
        elif not dns.get("proxy-server-nameserver") and name not in exact:
            if main_bound:
                blocked.add("bootstrap_cycle")
            else:
                review.add("bootstrap_unknown")

    return {
        "status": "blocked" if blocked else "review" if review else "candidate",
        "findings": sorted(blocked | review),
        "counts": {"groups": len(done & groups.keys()), "nodes": len(done & nodes.keys()),
                   "follow": len(follow), "resolvers": count, "server_names": len(aliases)},
    }


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError("input_error")


def main():
    parser = _Parser(add_help=False, allow_abbrev=False)
    parser.add_argument("config")
    parser.add_argument("--group", required=True)
    parser.add_argument("--follow", action="append", default=[])
    try:
        args = parser.parse_args()
        result = assess(load_config(args.config), args.group, args.follow)
    except Exception:
        # Parser and loader errors can contain paths, credentials or source text.
        result = {"status": "error", "findings": ["input_error"], "counts": {}}
    print(json.dumps(result, sort_keys=True))
    return {"candidate": 0, "error": 2}.get(result["status"], 1)


if __name__ == "__main__":
    sys.exit(main())
