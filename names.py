"""DNS name and address helpers."""

from __future__ import annotations

import ipaddress
import re
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from typing import Iterable, Optional, Union

import validators

IPAddress = Union[IPv4Address, IPv6Address]
IPNetwork = Union[IPv4Network, IPv6Network]

REVERSE_SUFFIXES = (".in-addr.arpa.", ".ip6.arpa.")
DECIMAL_OCTET = re.compile(r"^(0|[1-9][0-9]{0,2})$")
_HEX_NIBBLE = re.compile(r"^[0-9a-f]$")


def normalize_name(dns_name: Optional[str]) -> Optional[str]:
    """Lowercase FQDN with trailing dot, or None if blank or not a valid ASCII domain."""
    name = (dns_name or "").strip().rstrip(".").lower()
    if name and len(name) <= 253 and name.isascii() and validators.domain(name) is True:
        return f"{name}."
    return None


def normalize_ip(content: str) -> str:
    """Canonical text form of an address, so 2001:DB8:0::1 and 2001:db8::1 compare equal."""
    try:
        return str(ipaddress.ip_address(content))
    except ValueError:
        return content.lower()


def find_zone(name: str, zone_names: Iterable[str]) -> Optional[str]:
    """Return the most specific zone that contains `name`, or None."""
    matches = [z for z in zone_names if name == z or name.endswith("." + z)]
    return max(matches, key=len, default=None)


def ptr_name_to_ip(name: str) -> Optional[IPAddress]:
    """Reverse of ip.reverse_pointer; None for anything that isn't a full address."""
    name = name.lower()
    labels = name.rstrip(".").split(".")
    if name.endswith(".in-addr.arpa.") and len(labels) == 6:
        octets = labels[:4]
        if all(DECIMAL_OCTET.match(o) and int(o) <= 255 for o in octets):
            return IPv4Address(".".join(reversed(octets)))
    elif name.endswith(".ip6.arpa.") and len(labels) == 34:
        nibbles = labels[:32]
        if all(_HEX_NIBBLE.match(n) for n in nibbles):
            return IPv6Address(int("".join(reversed(nibbles)), 16))
    return None


def reverse_zone_network(zone: str) -> Optional[IPNetwork]:
    """The address block an (octet/nibble aligned) reverse zone covers, or None."""
    name = zone.lower().rstrip(".")
    labels = name.split(".")[:-2]
    if name.endswith("in-addr.arpa"):
        if len(labels) > 4 or not all(DECIMAL_OCTET.match(o) and int(o) <= 255 for o in labels):
            return None
        octets = list(reversed(labels)) + ["0"] * (4 - len(labels))
        return IPv4Network(f"{'.'.join(octets)}/{8 * len(labels)}")
    if name.endswith("ip6.arpa"):
        if len(labels) > 32 or not all(_HEX_NIBBLE.match(n) for n in labels):
            return None
        return IPv6Network((int("".join(reversed(labels)).ljust(32, "0"), 16), 4 * len(labels)))
    return None


def looks_classless(zone: str) -> bool:
    """True for zone names like 64-127.x.y.z.in-addr.arpa. or 0/26.x.y.z.in-addr.arpa."""
    return bool(re.search(r"[/-]", zone.split(".", 1)[0]))
