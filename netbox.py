"""Reading IP addresses from NetBox and deciding the DNS name for each."""

from __future__ import annotations

import ipaddress
import logging
from collections import defaultdict
from dataclasses import dataclass
from typing import Dict, FrozenSet, Iterable, List, Optional, Set, Tuple

import pynetbox

from config import Config
from names import IPAddress, IPNetwork, find_zone, normalize_name

log = logging.getLogger("netbox2dns")

SYNC_STATUSES = ("active", "dhcp", "slaac")


@dataclass(frozen=True)
class Address:
    ip: IPAddress
    dns_name: Optional[str]
    tags: FrozenSet[str] = frozenset()


def _status(record: object) -> Optional[str]:
    status = getattr(record, "status", None)
    return getattr(status, "value", status)


def _tags(record: object) -> FrozenSet[str]:
    """Lowercased names and slugs of a NetBox record's tags."""
    result = set()
    for tag in getattr(record, "tags", None) or []:
        for field in ("name", "slug"):
            value = tag.get(field) if isinstance(tag, dict) else getattr(tag, field, None)
            if isinstance(value, str) and value.strip():
                result.add(value.strip().lower())
    return frozenset(result)


def fetch_addresses(cfg: Config, nb: pynetbox.api) -> Dict[IPNetwork, List[Address]]:
    """Addresses per managed prefix: global table only, syncable statuses only."""
    result: Dict[IPNetwork, List[Address]] = {}
    for prefix in cfg.prefixes:
        found = []
        records = nb.ipam.ip_addresses.filter(parent=str(prefix), vrf_id="null", status=list(SYNC_STATUSES))
        for record in records:
            ip = ipaddress.ip_interface(record.address).ip
            # Re-check what the API filter should already have done, so a NetBox
            # that ignores a filter can never make us write outside our scope.
            if ip not in prefix or getattr(record, "vrf", None) is not None or _status(record) not in SYNC_STATUSES:
                log.debug("%s: outside the sync scope, ignoring", ip)
                continue
            found.append(Address(ip, record.dns_name, _tags(record)))
        result[prefix] = found
    return result


def resolve_names(
    cfg: Config, addresses: Iterable[Address]
) -> Tuple[Dict[IPAddress, str], Dict[IPAddress, Set[str]]]:
    """The DNS name (FQDN with trailing dot) for each IP, plus the IPs to leave alone.

    A real dns_name wins over a blank or invalid one; IPs without a usable name
    get the generated fallback name. IPs with conflicting names are held, mapped
    to those names, so none of their existing records are changed.
    """
    names_by_ip: Dict[IPAddress, Set[str]] = defaultdict(set)
    for addr in addresses:
        name = normalize_name(addr.dns_name)
        names_by_ip[addr.ip]  # register the IP even when it has no usable name
        if name:
            names_by_ip[addr.ip].add(name)
        elif (addr.dns_name or "").strip():
            log.warning("%s: dns_name %r is not a valid domain, using generated name", addr.ip, addr.dns_name)

    resolved: Dict[IPAddress, str] = {}
    held: Dict[IPAddress, Set[str]] = {}
    for ip, names in sorted(names_by_ip.items(), key=lambda item: (item[0].version, item[0])):
        if len(names) > 1:
            log.warning("%s: NetBox has conflicting dns_names %s, leaving its records alone", ip, sorted(names))
            held[ip] = set(names)
        elif names:
            resolved[ip] = next(iter(names))
        else:
            fallback = normalize_name(cfg.fallback_name(ip))
            if fallback is None:
                log.warning("%s: generated name %s is not valid, leaving its records alone", ip, cfg.fallback_name(ip))
                held[ip] = set()
            else:
                resolved[ip] = fallback
    return resolved, held


def skip_tagged(
    cfg: Config, addresses: Iterable[Address], resolved: Dict[IPAddress, str]
) -> Dict[IPAddress, str]:
    """`resolved` without the IPs that carry one of cfg.forward_skip_tags.

    IPs using the generated fallback name are kept: that name is ours to publish.

    Only IPs whose name is inside a forward zone are warned about; the others
    would get no A/AAAA record anyway.
    """
    if not cfg.forward_skip_tags:
        return resolved
    skip: Dict[IPAddress, Set[str]] = defaultdict(set)
    for addr in addresses:
        matched = addr.tags.intersection(cfg.forward_skip_tags)
        # Generated (fallback) names are fine to publish; only real dns_names are skipped.
        if matched and addr.ip in resolved and resolved[addr.ip] != normalize_name(cfg.fallback_name(addr.ip)):
            skip[addr.ip].update(matched)
    zone_names = [z.name for z in cfg.forward_zones]
    for ip in sorted(skip, key=lambda ip: (ip.version, ip)):
        if find_zone(resolved[ip], zone_names) is None:
            continue
        log.warning("%s: tagged %s in NetBox, no A/AAAA record for %s", ip, ", ".join(sorted(skip[ip])), resolved[ip])
    return {ip: name for ip, name in resolved.items() if ip not in skip}
