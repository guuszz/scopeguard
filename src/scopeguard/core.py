"""Scope parsing, normalization, and matching primitives."""

from __future__ import annotations

import ipaddress
import posixpath
import re
from dataclasses import dataclass
from enum import Enum
from urllib.parse import SplitResult, urlsplit, urlunsplit

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.?$",
    re.IGNORECASE,
)


class RuleKind(str, Enum):
    URL = "url"
    NETWORK = "network"
    IP = "ip"
    WILDCARD = "wildcard"
    DOMAIN = "domain"


@dataclass(frozen=True)
class Target:
    raw: str
    normalized: str
    kind: RuleKind
    host: str
    port: int | None = None
    scheme: str | None = None
    path: str = "/"


@dataclass(frozen=True)
class Rule:
    raw: str
    normalized: str
    kind: RuleKind
    host: str = ""
    port: int | None = None
    scheme: str | None = None
    path: str = "/"
    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None


@dataclass(frozen=True)
class Decision:
    target: str
    normalized: str
    allowed: bool
    reason: str
    matched_rule: str | None = None


class ScopeError(ValueError):
    """Raised when a target or rule is malformed."""


def _idna_host(host: str) -> str:
    host = host.strip().rstrip(".").lower()
    if not host:
        raise ScopeError("empty host")
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ScopeError(f"invalid host: {host}") from exc


def _normalize_path(path: str) -> str:
    if not path:
        return "/"
    trailing = path.endswith("/")
    normalized = posixpath.normpath("/" + path.lstrip("/"))
    if trailing and normalized != "/":
        normalized += "/"
    return normalized


def _normalize_url(raw: str) -> Target:
    parsed = urlsplit(raw)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ScopeError("only http and https URLs are supported")
    if parsed.username or parsed.password:
        raise ScopeError("credentials in URLs are not supported")
    if not parsed.hostname:
        raise ScopeError("URL has no host")

    host = _idna_host(parsed.hostname)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ScopeError("invalid URL port") from exc
    scheme = parsed.scheme.lower()
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        port = None

    display_host = f"[{host}]" if ":" in host else host
    netloc = f"{display_host}:{port}" if port else display_host
    path = _normalize_path(parsed.path)
    normalized = urlunsplit(SplitResult(scheme, netloc, path, parsed.query, ""))
    return Target(raw=raw, normalized=normalized, kind=RuleKind.URL, host=host,
                  port=port, scheme=scheme, path=path)


def normalize_target(raw: str) -> Target:
    """Normalize a URL, IP address, CIDR, or domain target."""
    value = raw.strip()
    if not value:
        raise ScopeError("target is empty")
    if "://" in value:
        return _normalize_url(value)

    try:
        network = ipaddress.ip_network(value, strict=False)
        if "/" in value:
            return Target(value, str(network), RuleKind.NETWORK, str(network.network_address))
        address = ipaddress.ip_address(value)
        return Target(value, str(address), RuleKind.IP, str(address))
    except ValueError:
        pass

    host = _idna_host(value)
    if not DOMAIN_RE.fullmatch(host):
        raise ScopeError(f"invalid domain: {value}")
    return Target(value, host, RuleKind.DOMAIN, host)


def parse_rule(raw: str) -> Rule:
    value = raw.strip()
    if value.startswith("*."):
        host = _idna_host(value[2:])
        if not DOMAIN_RE.fullmatch(host):
            raise ScopeError(f"invalid wildcard rule: {value}")
        return Rule(raw=value, normalized=f"*.{host}", kind=RuleKind.WILDCARD, host=host)

    target = normalize_target(value)
    network = None
    if target.kind == RuleKind.NETWORK:
        network = ipaddress.ip_network(target.normalized)
    return Rule(raw=value, normalized=target.normalized, kind=target.kind, host=target.host,
                port=target.port, scheme=target.scheme, path=target.path, network=network)


def _matches(rule: Rule, target: Target) -> bool:
    if rule.kind == RuleKind.NETWORK:
        try:
            return ipaddress.ip_address(target.host) in rule.network  # type: ignore[operator]
        except ValueError:
            return False
    if rule.kind == RuleKind.IP:
        return target.host == rule.host
    if rule.kind == RuleKind.WILDCARD:
        return target.host.endswith("." + rule.host) and target.host != rule.host
    if rule.kind == RuleKind.DOMAIN:
        return target.host == rule.host
    if rule.kind == RuleKind.URL:
        if target.kind != RuleKind.URL:
            return False
        same_origin = (
            target.scheme == rule.scheme and target.host == rule.host and target.port == rule.port
        )
        path_prefix = target.path == rule.path or target.path.startswith(rule.path.rstrip("/") + "/")
        return same_origin and path_prefix
    return False


class Scope:
    """Compiled allow/deny rules. Deny rules always take precedence."""

    def __init__(self, allow: list[str], deny: list[str] | None = None):
        if not allow:
            raise ScopeError("scope must contain at least one allow rule")
        self.allow = [parse_rule(rule) for rule in allow]
        self.deny = [parse_rule(rule) for rule in (deny or [])]

    def check(self, raw_target: str) -> Decision:
        target = normalize_target(raw_target)
        if target.kind == RuleKind.NETWORK:
            return self._check_network(target)
        for rule in self.deny:
            if _matches(rule, target):
                return Decision(raw_target, target.normalized, False, "matched deny rule", rule.raw)
        for rule in self.allow:
            if _matches(rule, target):
                return Decision(raw_target, target.normalized, True, "matched allow rule", rule.raw)
        return Decision(raw_target, target.normalized, False, "no allow rule matched")

    def _check_network(self, target: Target) -> Decision:
        """Approve an entire network, never just its first address or an allow union."""
        network = ipaddress.ip_network(target.normalized)
        for rule in self.deny:
            if rule.kind == RuleKind.NETWORK:
                excluded = rule.network
            else:
                try:
                    excluded = ipaddress.ip_network(ipaddress.ip_address(rule.host))
                except ValueError:
                    return Decision(target.raw, target.normalized, False,
                                    "CIDR exclusion requires unresolved hostname", rule.raw)
            if excluded is not None and excluded.version == network.version:
                if network.overlaps(excluded):
                    return Decision(target.raw, target.normalized, False,
                                    "CIDR intersects deny rule", rule.raw)
        for rule in self.allow:
            if rule.kind == RuleKind.NETWORK:
                permitted = rule.network
            elif rule.kind == RuleKind.IP:
                permitted = ipaddress.ip_network(ipaddress.ip_address(rule.host))
            else:
                continue
            if permitted is not None and permitted.version == network.version:
                if network.subnet_of(permitted):
                    return Decision(target.raw, target.normalized, True,
                                    "entire CIDR contained in allow rule", rule.raw)
        return Decision(target.raw, target.normalized, False,
                        "entire CIDR not contained in a single allow rule")

