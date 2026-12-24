"""
Network Control (spec section 5: "Restricts external destinations and
logs network requests to reduce exfiltration risk.")

Distinct from the Permission Engine's command gate: `curl https://x` is
gated at the command level in sandbox.py, but the same command is fine or
dangerous purely depending on which host it reaches -- so this module
inspects the destination itself against an allow/block list plus a small
set of always-blocked patterns (bare IP literals, .onion, localhost, and
the cloud metadata endpoint, which is a classic SSRF/exfiltration target
regardless of what any policy says).
"""

from __future__ import annotations

import ipaddress
import re
import socket
import threading
from dataclasses import dataclass, field
from urllib.parse import urlparse

from codefence.sandbox import CommandDecision, Decision

# Always blocked, regardless of policy -- these are almost never a
# legitimate destination for an AI agent's own outbound request.
DEFAULT_BLOCKED_HOST_PATTERNS = [
    r".*\.onion$",
    r"^(\d{1,3}\.){3}\d{1,3}$",   # bare IPv4 literal -- suspicious for agent-initiated egress
    r"^localhost$",
    r"^127\.",
    r"^169\.254\.169\.254$",      # cloud metadata endpoint (AWS/GCP/Azure) -- classic SSRF target
    # Names that resolve to the local machine or an internal network. (Every IP
    # literal, in any encoding, is blocked separately by _is_ip_literal.)
    r"(^|.*\.)localhost$", r".*\.internal$", r".*\.local$", r".*\.localdomain$", r".*\.home\.arpa$",
    r"^instance-data$", r"^metadata$", r".*\.svc$", r".*\.svc\.cluster\.local$",
]

# Schemes that smuggle other protocols or read local files through a "URL".
_BLOCKED_SCHEMES = frozenset({"file", "gopher", "dict", "tftp", "ldap", "ldaps", "jar", "netdoc"})


@dataclass
class NetworkPolicy:
    allowed_domains: list[str] = field(default_factory=list)   # exact host or "*.suffix"
    blocked_domains: list[str] = field(default_factory=list)   # exact host or "*.suffix"
    blocked_patterns: list[str] = field(default_factory=lambda: list(DEFAULT_BLOCKED_HOST_PATTERNS))
    # Resolve the host and BLOCK if it points at a non-public address (an allow-listed or
    # unknown name repointed at 10.0.0.5, `169.254.169.254.nip.io`, ...). Bounded by dns_timeout.
    resolve_dns: bool = True
    dns_timeout: float = 2.0

    @classmethod
    def from_config(cls, cfg) -> "NetworkPolicy":
        return cls(
            allowed_domains=list(cfg.get("network.allowed_domains", [])),
            blocked_domains=list(cfg.get("network.blocked_domains", [])),
            resolve_dns=bool(cfg.get("network.resolve_dns", True)),
        )


def extract_host(target: str) -> str | None:
    """Pull the hostname out of a URL or a bare host[:port] string."""
    candidate = target if "://" in target else f"//{target}"
    return urlparse(candidate).hostname


def _domain_matches(host: str, pattern: str) -> bool:
    if pattern.startswith("*."):
        suffix = pattern[2:]
        return host == suffix or host.endswith("." + suffix)
    return host == pattern


def _normalize_host(host: str) -> str:
    return host.strip().lower().rstrip(".")


def _is_ip_literal(host: str) -> bool:
    """True for an IP address in ANY spelling a client will accept: dotted quad,
    IPv6 (incl. IPv4-mapped), and the legacy forms `inet_aton` takes --
    decimal (2130706433), hex (0x7f000001), octal (0177.0.0.1), short (127.1)."""
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
        return True
    except ValueError:
        pass
    if re.fullmatch(r"[0-9a-fA-FxX.]+", host):
        try:
            socket.inet_aton(host)
            return True
        except OSError:
            pass
    return False


def _host_from_authority(authority: str) -> str | None:
    """Host part of `userinfo@host:port` / `[v6]:port` (no scheme, no path)."""
    hostport = authority.rsplit("@", 1)[-1]
    if hostport.startswith("["):
        end = hostport.find("]")
        return hostport[1:end] if end != -1 else None
    return hostport.rsplit(":", 1)[0] if hostport.count(":") == 1 else (hostport or None)


def _analyse_target(target: str) -> tuple[list[str], str | None, bool]:
    """-> (candidate hosts, scheme, ambiguous).

    URL parsers DISAGREE: `https://evil.example\\@pypi.org/` is host pypi.org to
    Python's urlparse but host evil.example to curl and browsers (which treat
    a backslash as a path separator). So every plausible interpretation is
    collected; a target is only trusted when there is exactly one and nothing
    about it is ambiguous.
    """
    # Only plain spaces at the ends are forgiven. Any other whitespace or control character
    # (a trailing tab, CR/LF) must be seen: stripping it first would hide it from the check.
    text = target.strip(" ")
    ambiguous = any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in text) or not text.isascii()
    scheme_match = re.match(r"^([A-Za-z][A-Za-z0-9+.-]*)://", text)
    scheme = scheme_match.group(1).lower() if scheme_match else None
    if scheme is None:
        # Opaque forms such as `jar:http://...` / `file:/etc/passwd` have no `//` after the scheme.
        opaque = re.match(r"^([A-Za-z][A-Za-z0-9+.-]*):(?!\d+(?:/|$))", text)
        if opaque and opaque.group(1).lower() in _BLOCKED_SCHEMES:
            scheme = opaque.group(1).lower()
    rest = text[scheme_match.end():] if scheme_match else text.lstrip("/")

    hosts: list[str] = []
    candidate = text if ("://" in text or text.startswith("//")) else f"//{text}"
    try:
        primary = urlparse(candidate).hostname
    except ValueError:
        primary = None
    if primary:
        hosts.append(primary)

    authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
    if "\\" in rest.split("/", 1)[0] or "\\" in authority:
        ambiguous = True                                   # backslash: parsers disagree about where the host ends
        alt = _host_from_authority(re.split(r"[\\/?#]", rest, maxsplit=1)[0])
        if alt:
            hosts.append(alt)
    if "@" in authority or "%" in authority:
        ambiguous = True                                   # userinfo / percent-encoding: never trust it as a decoy-free host
    # A port must be digits within range. `host:abc` is rejected by some clients and read as
    # part of the host/userinfo by others -- another parser differential.
    port_text = authority.rsplit("@", 1)[-1]
    if not port_text.startswith("["):
        port_text = port_text.partition(":")[2] if port_text.count(":") == 1 else ""
    else:
        port_text = port_text.partition("]")[2].lstrip(":")
    if port_text and not (port_text.isdigit() and int(port_text) <= 65535):
        ambiguous = True
    if authority.rsplit("@", 1)[-1].count(":") > 1 and not authority.rsplit("@", 1)[-1].startswith("["):
        ambiguous = True                                   # multiple colons outside brackets
    if "@" in authority:
        # The userinfo is not the host -- but a URL that dresses a blocked
        # destination up as userinfo is a decoy at best, so it is judged too
        # (for BLOCKING only: ambiguity already rules out ALLOW).
        userinfo_host = authority.rsplit("@", 1)[0].split(":", 1)[0]
        if userinfo_host:
            hosts.append(userinfo_host)
    return [h for h in dict.fromkeys(hosts) if h], scheme, ambiguous


def _resolve_host(host: str, timeout: float = 2.0) -> list[str] | None:
    """Addresses `host` resolves to, or None if it does not resolve (or the lookup
    exceeds `timeout`). The lookup runs in a daemon thread so a slow or hostile
    resolver cannot stall the check."""
    result: dict[str, list[str] | None] = {}

    def work() -> None:
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            result["ips"] = sorted({str(info[4][0]).split("%", 1)[0] for info in infos})
        except Exception:                       # any resolver failure (or oddity) means "did not resolve"
            result["ips"] = None

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    thread.join(timeout)
    return result.get("ips")


def _is_non_public(ip_text: str) -> bool:
    """Private, loopback, link-local (incl. cloud metadata), CGNAT/shared (100.64/10 --
    Alibaba metadata lives there), reserved, multicast, unspecified, documentation..."""
    try:
        ip = ipaddress.ip_address(ip_text.split("%", 1)[0])
    except ValueError:
        return True                                           # an answer we cannot interpret is not trusted
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    # `is_global` alone is not enough: Python counts multicast as global.
    return (not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_unspecified
            or ip.is_loopback or ip.is_link_local or ip.is_private)


def evaluate_network_request(target: str, policy: NetworkPolicy | None = None) -> CommandDecision:
    """The single enforcement point for outbound network destinations.

    Precedence: dangerous scheme > IP literal (any encoding) > always-blocked
    patterns > policy blocklist > (ambiguity => REVIEW) > policy allowlist >
    default REVIEW. If ANY plausible reading of the target is blocked, it is
    blocked. An unparseable target is REVIEW rather than either extreme, since
    allowing or blocking a destination CodeFence could not even identify would
    be a guess.
    """
    policy = policy or NetworkPolicy()
    label = f"network:{target}"
    hosts, scheme, ambiguous = _analyse_target(target)

    if scheme in _BLOCKED_SCHEMES:
        return CommandDecision(label, Decision.BLOCK, f"scheme '{scheme}://' can read local files or smuggle other protocols")
    if not hosts:
        return CommandDecision(label, Decision.REVIEW, "could not parse a hostname from target; requires review")

    normalized = [_normalize_host(h) for h in hosts]
    for host in normalized:
        if _is_ip_literal(host):
            return CommandDecision(label, Decision.BLOCK, f"host '{host}' is an IP literal; agent-initiated egress to raw IPs is always blocked")
        for pattern in policy.blocked_patterns:
            if re.match(pattern, host):
                return CommandDecision(label, Decision.BLOCK, f"host '{host}' matched a blocked pattern: {pattern}")
        for pattern in policy.blocked_domains:
            if _domain_matches(host, pattern):
                return CommandDecision(label, Decision.BLOCK, f"host '{host}' is on the blocked-domains list")

    if ambiguous or len(normalized) != 1:
        return CommandDecision(
            label, Decision.REVIEW,
            "ambiguous URL (userinfo, backslash, percent-encoding, whitespace or control characters): "
            "clients may disagree about which host it reaches; requires review",
        )
    if scheme is not None and scheme not in ("http", "https"):
        return CommandDecision(
            label, Decision.REVIEW,
            f"scheme '{scheme}://' is not web traffic; an allowed DOMAIN does not allow every protocol to it; requires review",
        )
    host = normalized[0]
    if policy.resolve_dns:
        addresses = _resolve_host(host, policy.dns_timeout)
        for address in addresses or []:
            if _is_non_public(address):
                return CommandDecision(
                    label, Decision.BLOCK,
                    f"host '{host}' resolves to non-public address {address} (internal network, loopback or cloud metadata)",
                )
    for pattern in policy.allowed_domains:
        if _domain_matches(host, pattern):
            return CommandDecision(label, Decision.ALLOW, f"host '{host}' is on the allowed-domains list")
    return CommandDecision(
        label, Decision.REVIEW,
        f"host '{host}' is not on either the allow-list or block-list; requires review",
    )
