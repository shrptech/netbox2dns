"""Loading and validating config.yaml."""

from __future__ import annotations

import ipaddress
import re
import sys
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from typing import FrozenSet, List, Optional, Tuple
from urllib.parse import urlparse

import validators
import yaml

from names import DECIMAL_OCTET, REVERSE_SUFFIXES, IPAddress, IPNetwork, find_zone, normalize_name

MIN_PREFIXLEN = {4: 8, 6: 16}
MAX_TTL = 2**31 - 1
PROVIDERS = ("powerdns", "cloudflare")
_CLASSLESS_LABEL = re.compile(r"^[0-9a-z][0-9a-z/-]*$")


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class ClasslessZone:
    """An RFC 2317 zone, e.g. 64-127.113.0.203.in-addr.arpa. for 203.0.113.64/26."""

    zone: str
    prefix: IPv4Network

    def ptr_name(self, ip: IPAddress) -> str:
        return f"{ip.packed[-1]}.{self.zone}"

    def name_to_ip(self, name: str) -> Optional[IPv4Address]:
        if not name.endswith("." + self.zone):
            return None
        label = name[: -len(self.zone) - 1]
        if not DECIMAL_OCTET.match(label) or int(label) > 255:
            return None
        ip = IPv4Address(int(self.prefix.network_address) & ~0xFF | int(label))
        return ip if ip in self.prefix else None


@dataclass(frozen=True)
class ForwardZone:
    """A forward zone we publish A/AAAA records in, and where it is hosted."""

    name: str
    provider: str


def _int(raw: dict, key: str, default: int, low: int, high: int) -> int:
    value = raw.get(key, default)
    # bool is a subclass of int, so `true` would otherwise be accepted as 1.
    if type(value) is not int or not low <= value <= high:
        raise ConfigError(f"'{key}' must be a whole number from {low} to {high}, got {value!r}")
    return value


def _url(raw: dict, key: str) -> str:
    value = raw[key]
    parsed = urlparse(value) if isinstance(value, str) else None
    if parsed is None or parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ConfigError(f"'{key}' must be an http(s) URL, got {value!r}")
    return value


def _list(raw: dict, key: str) -> list:
    value = raw.get(key) or []
    if not isinstance(value, list):
        raise ConfigError(f"'{key}' must be a list")
    return value


def _prefixes(raw: dict) -> List[IPNetwork]:
    prefixes = []
    for item in _list(raw, "prefixes"):
        try:
            net = ipaddress.ip_network(str(item))
        except ValueError as exc:
            raise ConfigError(f"bad prefix: {exc}") from None
        if net.prefixlen < MIN_PREFIXLEN[net.version]:
            raise ConfigError(
                f"prefix {net} is too broad: IPv{net.version} prefixes must be "
                f"/{MIN_PREFIXLEN[net.version]} or longer"
            )
        prefixes.append(net)
    return prefixes


def _classless_zones(raw: dict, prefixes: List[IPNetwork]) -> Tuple[ClasslessZone, ...]:
    result: List[ClasslessZone] = []
    for entry in _list(raw, "classless_zones"):
        if not isinstance(entry, dict) or set(map(str, entry)) != {"zone", "prefix"}:
            raise ConfigError(f"each classless_zones entry needs exactly 'zone' and 'prefix', got {entry!r}")
        try:
            prefix = ipaddress.ip_network(str(entry["prefix"]))
        except ValueError as exc:
            raise ConfigError(f"classless_zones: bad prefix: {exc}") from None
        if prefix.version != 4 or not 25 <= prefix.prefixlen <= 32:
            raise ConfigError(f"classless_zones: {prefix} must be an IPv4 prefix from /25 to /32")
        if not any(prefix.subnet_of(p) for p in prefixes if p.version == 4):
            raise ConfigError(f"classless_zones: {prefix} is not inside any entry in 'prefixes'")

        zone = str(entry["zone"]).strip().lower().rstrip(".") + "."
        parent = ".".join(reversed(str(prefix.network_address).split(".")[:3])) + ".in-addr.arpa."
        label = zone[: -len(parent) - 1] if zone.endswith("." + parent) else ""
        if "." in label or not _CLASSLESS_LABEL.match(label):
            raise ConfigError(f"classless_zones: {zone} must be one label directly below {parent}")

        for other in result:
            if other.zone == zone or other.prefix.overlaps(prefix):
                raise ConfigError(f"classless_zones: {zone} ({prefix}) overlaps {other.zone} ({other.prefix})")
        result.append(ClasslessZone(zone, prefix))
    return tuple(result)


def _tag_list(raw: dict, key: str) -> FrozenSet[str]:
    tags = set()
    for item in _list(raw, key):
        if not isinstance(item, str) or not item.strip():
            raise ConfigError(f"'{key}' must be a list of tag names or slugs, got {item!r}")
        tags.add(item.strip().lower())
    return frozenset(tags)


def _forward_zones(raw: dict) -> Tuple[ForwardZone, ...]:
    result: List[ForwardZone] = []
    for entry in _list(raw, "forward_zones"):
        if not isinstance(entry, dict) or set(map(str, entry)) != {"name", "provider"}:
            raise ConfigError(f"each forward_zones entry needs exactly 'name' and 'provider', got {entry!r}")
        name = normalize_name(str(entry["name"]))
        if name is None or name.endswith(REVERSE_SUFFIXES) or name in ("in-addr.arpa.", "ip6.arpa."):
            raise ConfigError(f"forward_zones: {entry['name']!r} is not a valid forward zone name")
        provider = str(entry["provider"]).lower()
        if provider not in PROVIDERS:
            raise ConfigError(f"forward_zones: {name} has provider {provider!r}, expected one of {', '.join(PROVIDERS)}")
        if any(z.name == name for z in result):
            raise ConfigError(f"forward_zones: {name} is listed twice")
        result.append(ForwardZone(name, provider))
    return tuple(result)


@dataclass(frozen=True)
class Config:
    netbox_url: str
    pdns_url: str
    prefixes: List[IPNetwork]
    fallback_domain: str
    classless_zones: Tuple[ClasslessZone, ...] = ()
    forward_zones: Tuple[ForwardZone, ...] = ()
    forward_skip_tags: FrozenSet[str] = frozenset()
    ptr_ttl: int = 900
    forward_ttl: int = 900
    max_deletes: int = 50
    max_replaces: int = 50

    @classmethod
    def load(cls, path: Path) -> Config:
        try:
            with path.open() as fh:
                raw = yaml.safe_load(fh) or {}
        except OSError as exc:
            raise ConfigError(f"cannot read {path}: {exc}") from exc
        except yaml.YAMLError as exc:
            raise ConfigError(f"invalid YAML in {path}: {exc}") from exc
        try:
            return cls.from_dict(raw)
        except ConfigError as exc:
            raise ConfigError(f"{path}: {exc}") from None

    @classmethod
    def from_dict(cls, raw: object) -> Config:
        if not isinstance(raw, dict):
            raise ConfigError("top level must be a mapping")
        unknown = set(map(str, raw)) - cls.__dataclass_fields__.keys()
        if unknown:
            raise ConfigError(f"unknown keys: {', '.join(sorted(unknown))}")
        for key in ("netbox_url", "pdns_url", "prefixes", "fallback_domain"):
            if not raw.get(key):
                raise ConfigError(f"'{key}' is required")

        prefixes = _prefixes(raw)
        fallback_domain = str(raw["fallback_domain"]).strip().rstrip(".").lower()
        if not fallback_domain.isascii() or validators.domain(fallback_domain) is not True:
            raise ConfigError(f"fallback_domain {fallback_domain!r} is not a valid domain")

        forward_zones = _forward_zones(raw)
        if forward_zones and find_zone(f"{fallback_domain}.", [z.name for z in forward_zones]) is None:
            raise ConfigError(
                f"fallback_domain {fallback_domain} is not inside any forward_zones entry, "
                "so generated names would get no A/AAAA records"
            )

        return cls(
            netbox_url=_url(raw, "netbox_url"),
            pdns_url=_url(raw, "pdns_url"),
            prefixes=prefixes,
            fallback_domain=fallback_domain,
            classless_zones=_classless_zones(raw, prefixes),
            forward_zones=forward_zones,
            forward_skip_tags=_tag_list(raw, "forward_skip_tags"),
            ptr_ttl=_int(raw, "ptr_ttl", cls.ptr_ttl, 1, MAX_TTL),
            # 60-86400 is what Cloudflare accepts below Enterprise.
            forward_ttl=_int(raw, "forward_ttl", cls.forward_ttl, 60, 86400),
            max_deletes=_int(raw, "max_deletes", cls.max_deletes, 0, sys.maxsize),
            max_replaces=_int(raw, "max_replaces", cls.max_replaces, 0, sys.maxsize),
        )

    def is_managed(self, ip: IPAddress) -> bool:
        return any(ip in net for net in self.prefixes)

    def classless_for(self, ip: IPAddress) -> Optional[ClasslessZone]:
        return next((c for c in self.classless_zones if ip in c.prefix), None)

    def fallback_name(self, ip: IPAddress) -> str:
        label = str(ip).replace(".", "-").replace(":", "-")
        return f"static-{label}.{self.fallback_domain}"

    def uses_provider(self, provider: str) -> bool:
        return any(z.provider == provider for z in self.forward_zones)
