"""PTR records in PowerDNS reverse zones, including RFC 2317 classless zones."""

from __future__ import annotations

import logging
from functools import partial
from typing import Dict, Iterable, List, Optional, Set, Tuple

from config import ClasslessZone, Config
from names import REVERSE_SUFFIXES, IPAddress, find_zone, looks_classless, ptr_name_to_ip, reverse_zone_network
from pdns import PowerDNS, is_writable
from records import Desired, ZonePlan, ZoneRecords, diff_records, pdns_rrsets

log = logging.getLogger("netbox2dns")


def ptr_location(cfg: Config, ip: IPAddress, zone_names: Set[str]) -> Optional[Tuple[str, str]]:
    """(zone, PTR name) for `ip`, honouring RFC 2317 classless zones."""
    classless = cfg.classless_for(ip)
    if classless is not None:
        return classless.zone, classless.ptr_name(ip)
    ptr = f"{ip.reverse_pointer}."
    zone = find_zone(ptr, zone_names)
    return (zone, ptr) if zone else None


def build_ptr_desired(
    cfg: Config, resolved: Dict[IPAddress, str], held_ips: Iterable[IPAddress], zone_names: Set[str]
) -> Tuple[Desired, int]:
    """Desired PTRs per zone, and how many addresses have no reverse zone at all."""
    desired = Desired()
    for ip in held_ips:
        location = ptr_location(cfg, ip, zone_names)
        if location:
            desired.held.add((location[1], "PTR"))
    unplaced = 0
    for ip, name in resolved.items():
        location = ptr_location(cfg, ip, zone_names)
        if location is None:
            log.error("%s: no reverse zone for it in PowerDNS, cannot publish its PTR", ip)
            unplaced += 1
            continue
        zone, ptr = location
        desired.records[zone][(ptr, "PTR")] = (name,)
    return desired, unplaced


def read_ptr_zone(cfg: Config, pdns: PowerDNS, zone: dict, classless: Optional[ClasslessZone]) -> ZoneRecords:
    """Managed PTRs in a zone. Anything outside our prefixes is never included."""
    state = ZoneRecords()
    for rrset in pdns.get_zone(zone["id"])["rrsets"]:
        if rrset["type"] not in ("PTR", "CNAME"):
            continue
        name = rrset["name"].lower()
        if classless is not None:
            ip = classless.name_to_ip(name)
        else:
            ip = ptr_name_to_ip(name)
            # Addresses delegated to a classless zone are never touched in the parent.
            if ip is not None and cfg.classless_for(ip) is not None:
                continue
        if ip is None or not cfg.is_managed(ip):
            continue
        if rrset["type"] == "CNAME":
            state.blocked.add(name)
        elif any(r.get("disabled") for r in rrset["records"]):
            log.warning("%s: has disabled records, leaving it alone", name)
            state.blocked.add(name)
        else:
            values = tuple(sorted(r["content"].lower() for r in rrset["records"]))
            state.current[(name, "PTR")] = (values, rrset["ttl"])
    return state


def _relevant(cfg: Config, zone_name: str) -> bool:
    net = reverse_zone_network(zone_name)
    return net is not None and any(net.version == p.version and net.overlaps(p) for p in cfg.prefixes)


def missing_classless_zones(cfg: Config, pdns_zones: Dict[str, dict]) -> List[str]:
    return sorted({c.zone for c in cfg.classless_zones} - pdns_zones.keys())


def plan_ptr(
    cfg: Config,
    pdns: PowerDNS,
    pdns_zones: Dict[str, dict],
    resolved: Dict[IPAddress, str],
    held_ips: Iterable[IPAddress],
    api_errors: tuple,
) -> Tuple[List[ZonePlan], bool]:
    """Plans for every reverse zone that needs changes, and whether anything failed.

    PTRs that cannot be published (no reverse zone, or a zone that can't be
    written) count as failures, so a scheduled run doesn't report success while
    records go stale.
    """
    zones = {name: z for name, z in pdns_zones.items() if name.endswith(REVERSE_SUFFIXES)}
    classless_by_zone = {c.zone: c for c in cfg.classless_zones}
    for name in sorted(zones):
        if looks_classless(name) and name not in classless_by_zone and _relevant(cfg, name.split(".", 1)[1]):
            log.warning("%s looks like an RFC 2317 zone but is not in classless_zones, ignoring it", name)

    desired, unplaced = build_ptr_desired(cfg, resolved, held_ips, set(zones))
    plans: List[ZonePlan] = []
    failed = unplaced > 0
    for name, zone in sorted(zones.items()):
        wanted = desired.records.get(name, {})
        classless = classless_by_zone.get(name)
        if not wanted and classless is None and not _relevant(cfg, name):
            continue
        if not is_writable(zone):
            if wanted:
                log.error("%s: zone kind %r cannot be written, %d PTRs not published", name, zone.get("kind"), len(wanted))
                failed = True
            continue
        try:
            state = read_ptr_zone(cfg, pdns, zone, classless)
        except api_errors as exc:
            log.error("%s: could not read zone: %s", name, exc)
            failed = True
            continue
        changes = diff_records(name, wanted, desired.held, state, cfg.ptr_ttl)
        if changes:
            apply = partial(pdns.patch_rrsets, zone["id"], pdns_rrsets(changes, cfg.ptr_ttl))
            plans.append(ZonePlan(f"powerdns:{name}", changes, apply))
    return plans, failed
