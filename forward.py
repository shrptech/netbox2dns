"""A/AAAA records in forward zones hosted in PowerDNS or Cloudflare.

Only record sets tagged with MARKER are ever changed or deleted, and a tagged
record is only deleted when all its addresses are inside the managed prefixes.
A name that holds a CNAME or any untagged (hand-made), proxied or disabled
A/AAAA record is left completely alone, and so is the zone apex.
"""

from __future__ import annotations

import ipaddress
import logging
from collections import defaultdict
from functools import partial
from typing import Dict, Iterable, List, Optional, Set, Tuple

from cloudflare_client import Cloudflare
from config import Config
from names import IPAddress, find_zone, normalize_ip
from pdns import PowerDNS, is_writable
from records import Change, Desired, Key, Values, ZonePlan, ZoneRecords, diff_records, pdns_rrsets

log = logging.getLogger("netbox2dns")

MARKER = "managed by netbox2dns"
ADDRESS_TYPES = ("A", "AAAA")


def record_type(ip: IPAddress) -> str:
    return "A" if ip.version == 4 else "AAAA"


def build_forward_desired(
    resolved: Dict[IPAddress, str], held_ips: Dict[IPAddress, Set[str]], zone_names: Iterable[str]
) -> Desired:
    """One A/AAAA per name. Shared names, apex names and held IPs' names are held."""
    zone_names = list(zone_names)
    desired = Desired()
    for ip, names in held_ips.items():
        desired.held.update((name, record_type(ip)) for name in names)

    ips_by_key: Dict[Key, Set[str]] = defaultdict(set)
    for ip, name in resolved.items():
        ips_by_key[(name, record_type(ip))].add(str(ip))

    for (name, rtype), ips in sorted(ips_by_key.items()):
        zone = find_zone(name, zone_names)
        if zone is None:
            log.debug("%s: not in any forward zone, no %s record", name, rtype)
            continue
        if name == zone:
            log.warning("%s: is the zone apex, refusing to manage its %s record", name, rtype)
            desired.held.add((name, rtype))
            continue
        if len(ips) > 1:
            log.warning("%s: shared by %s in NetBox, leaving its %s record alone", name, ", ".join(sorted(ips)), rtype)
            desired.held.add((name, rtype))
            continue
        desired.records[zone][(name, rtype)] = tuple(ips)
    return desired


def protected_keys(
    cfg: Config, state: ZoneRecords, wanted: Dict[Key, Values], held_ips: Iterable[IPAddress]
) -> Set[Key]:
    """Existing record sets this run must not touch even though they are tagged.

    * sets pointing at an IP that is held (conflicting names in NetBox)
    * sets that would be deleted but point outside the managed prefixes, so a
      prefix removed from the config, or another deployment sharing the zone,
      never loses records to this run
    """
    held_values = {str(ip) for ip in held_ips}
    protected = set()
    for key, (values, _) in state.current.items():
        if held_values.intersection(values):
            protected.add(key)
        elif key not in wanted and not all(_is_managed_ip(cfg, v) for v in values):
            protected.add(key)
    return protected


def _is_managed_ip(cfg: Config, value: str) -> bool:
    try:
        return cfg.is_managed(ipaddress.ip_address(value))
    except ValueError:
        return False


# --------------------------------------------------------------------------- PowerDNS


def read_pdns_forward(pdns: PowerDNS, zone: dict) -> ZoneRecords:
    state = ZoneRecords()
    for rrset in pdns.get_zone(zone["id"])["rrsets"]:
        name, rtype = rrset["name"].lower(), rrset["type"]
        if rtype == "CNAME":
            state.blocked.add(name)
        elif rtype in ADDRESS_TYPES:
            tagged = any(c.get("content") == MARKER for c in rrset.get("comments") or [])
            disabled = any(r.get("disabled") for r in rrset["records"])
            if tagged and not disabled:
                values = tuple(sorted(normalize_ip(r["content"]) for r in rrset["records"]))
                state.current[(name, rtype)] = (values, rrset["ttl"])
            else:
                state.blocked.add(name)
    return state


# --------------------------------------------------------------------------- Cloudflare


class CloudflareZone:
    """Reads and writes our A/AAAA records in one Cloudflare zone."""

    def __init__(self, cf: Cloudflare, name: str) -> None:
        self.cf = cf
        self.name = name
        self.zone_id = ""
        self.record_ids: Dict[Key, List[str]] = {}

    def read(self) -> ZoneRecords:
        self.zone_id = self.cf.zone_id(self.name)
        groups: Dict[Key, List[dict]] = defaultdict(list)
        state = ZoneRecords()
        for record in self.cf.list_records(self.zone_id):
            name = record["name"].lower().rstrip(".") + "."
            if record["type"] == "CNAME":
                state.blocked.add(name)
            elif record["type"] in ADDRESS_TYPES:
                groups[(name, record["type"])].append(record)

        for key, records in groups.items():
            if not all(r.get("comment") == MARKER and not r.get("proxied") for r in records):
                state.blocked.add(key[0])
                continue
            ttls = {r.get("ttl") for r in records}
            values = tuple(sorted(normalize_ip(r["content"]) for r in records))
            # Differing TTLs inside one set can't match any desired TTL, forcing a rewrite.
            state.current[key] = (values, ttls.pop() if len(ttls) == 1 else -1)
            self.record_ids[key] = [r["id"] for r in records]
        return state

    def apply(self, changes: List[Change], ttl: int) -> None:
        """Apply `changes`; each change's deletes and creates go in the same batch request."""
        groups = []
        for change in changes:
            deletes = self.record_ids[change.key] if change.action in ("replace", "delete") else []
            posts = [
                {
                    "name": change.name.rstrip("."),
                    "type": change.rtype,
                    "content": value,
                    "ttl": ttl,
                    "proxied": False,
                    "comment": MARKER,
                }
                for value in change.new
            ]
            groups.append((deletes, posts))
        self.cf.batch(self.zone_id, groups)


# --------------------------------------------------------------------------- planning


def plan_forward(
    cfg: Config,
    pdns: PowerDNS,
    pdns_zones: Dict[str, dict],
    cf: Optional[Cloudflare],
    resolved: Dict[IPAddress, str],
    held_ips: Dict[IPAddress, Set[str]],
    api_errors: tuple,
) -> Tuple[List[ZonePlan], bool]:
    """Plans for every configured forward zone that needs changes, and whether any zone failed."""
    desired = build_forward_desired(resolved, held_ips, [z.name for z in cfg.forward_zones])
    ttl = cfg.forward_ttl
    plans: List[ZonePlan] = []
    failed = False
    for fz in cfg.forward_zones:
        label = f"{fz.provider}:{fz.name}"
        try:
            if fz.provider == "powerdns":
                zone = pdns_zones.get(fz.name)
                if zone is None:
                    log.error("%s: zone not found in PowerDNS", label)
                    failed = True
                    continue
                if not is_writable(zone):
                    log.error("%s: zone kind %r cannot be written", label, zone.get("kind"))
                    failed = True
                    continue
                state = read_pdns_forward(pdns, zone)
                writer = lambda changes, zone_id=zone["id"]: pdns.patch_rrsets(  # noqa: E731
                    zone_id, pdns_rrsets(changes, ttl, comment=MARKER)
                )
            else:
                if cf is None:
                    raise RuntimeError("Cloudflare client missing for a Cloudflare zone")
                handle = CloudflareZone(cf, fz.name)
                state = handle.read()
                writer = partial(handle.apply, ttl=ttl)
        except api_errors as exc:
            log.error("%s: could not read zone: %s", label, exc)
            failed = True
            continue

        wanted = desired.records.get(fz.name, {})
        held = desired.held | protected_keys(cfg, state, wanted, held_ips)
        changes = diff_records(label, wanted, held, state, ttl)
        if changes:
            plans.append(ZonePlan(label, changes, partial(writer, changes)))
    return plans, failed
