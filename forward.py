"""A/AAAA records in forward zones hosted in PowerDNS or Cloudflare.

Only record sets tagged with MARKER are ever changed or deleted. A name that
holds a CNAME or any untagged (hand-made), proxied or disabled A/AAAA record
is left completely alone.
"""

from __future__ import annotations

import logging
from collections import defaultdict
from functools import partial
from typing import Dict, Iterable, List, Set, Tuple

from cloudflare_client import Cloudflare
from config import Config
from names import IPAddress, find_zone, normalize_ip
from pdns import PowerDNS
from records import Change, Desired, Key, ZonePlan, ZoneRecords, diff_records, pdns_rrsets

log = logging.getLogger("netbox2dns")

MARKER = "managed by netbox2dns"
ADDRESS_TYPES = ("A", "AAAA")
WRITABLE_ZONE_KINDS = {"native", "master", "primary"}


def record_type(ip: IPAddress) -> str:
    return "A" if ip.version == 4 else "AAAA"


def build_forward_desired(resolved: Dict[IPAddress, str], zone_names: Iterable[str]) -> Desired:
    """One A/AAAA per name. A name shared by several IPs of one type is held."""
    zone_names = list(zone_names)
    ips_by_key: Dict[Key, Set[str]] = defaultdict(set)
    for ip, name in resolved.items():
        ips_by_key[(name, record_type(ip))].add(str(ip))

    desired = Desired()
    for (name, rtype), ips in sorted(ips_by_key.items()):
        zone = find_zone(name, zone_names)
        if zone is None:
            log.debug("%s: not in any forward zone, no %s record", name, rtype)
            continue
        if len(ips) > 1:
            log.warning("%s: shared by %s in NetBox, leaving its %s record alone", name, ", ".join(sorted(ips)), rtype)
            desired.held.add((name, rtype))
            continue
        desired.records[zone][(name, rtype)] = tuple(ips)
    return desired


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
        deletes: List[str] = []
        posts: List[dict] = []
        for change in changes:
            if change.action in ("replace", "delete"):
                deletes.extend(self.record_ids[change.key])
            for value in change.new:
                posts.append({
                    "name": change.name.rstrip("."),
                    "type": change.rtype,
                    "content": value,
                    "ttl": ttl,
                    "proxied": False,
                    "comment": MARKER,
                })
        self.cf.batch(self.zone_id, deletes, posts)


# --------------------------------------------------------------------------- planning


def plan_forward(
    cfg: Config,
    pdns: PowerDNS,
    pdns_zones: Dict[str, dict],
    cf: Cloudflare,
    resolved: Dict[IPAddress, str],
    api_errors: tuple,
) -> Tuple[List[ZonePlan], bool]:
    """Plans for every configured forward zone that needs changes, and whether any zone failed."""
    desired = build_forward_desired(resolved, [z.name for z in cfg.forward_zones])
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
                if str(zone.get("kind", "")).lower() not in WRITABLE_ZONE_KINDS:
                    log.error("%s: zone kind %r cannot be written here", label, zone.get("kind"))
                    failed = True
                    continue
                state = read_pdns_forward(pdns, zone)
                writer = lambda changes, zone_id=zone["id"]: pdns.patch_rrsets(  # noqa: E731
                    zone_id, pdns_rrsets(changes, ttl, comment=MARKER)
                )
            else:
                handle = CloudflareZone(cf, fz.name)
                state = handle.read()
                writer = partial(handle.apply, ttl=ttl)
        except api_errors as exc:
            log.error("%s: could not read zone: %s", label, exc)
            failed = True
            continue

        changes = diff_records(label, desired.records.get(fz.name, {}), desired.held, state, ttl)
        if changes:
            plans.append(ZonePlan(label, changes, partial(writer, changes)))
    return plans, failed
