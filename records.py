"""Provider-neutral record sets, diffing and change plans."""

from __future__ import annotations

import logging
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set, Tuple

log = logging.getLogger("netbox2dns")

Key = Tuple[str, str]  # (owner name with trailing dot, record type)
Values = Tuple[str, ...]  # sorted record contents


@dataclass
class Desired:
    records: Dict[str, Dict[Key, Values]] = field(default_factory=lambda: defaultdict(dict))  # zone -> records
    held: Set[Key] = field(default_factory=set)  # record sets to leave exactly as they are


@dataclass
class ZoneRecords:
    """What a zone currently holds that we manage, and names we must not touch."""

    current: Dict[Key, Tuple[Values, int]] = field(default_factory=dict)  # key -> (values, ttl)
    blocked: Set[str] = field(default_factory=set)  # names holding records we don't manage


@dataclass(frozen=True)
class Change:
    action: str  # create | replace | delete
    name: str
    rtype: str
    old: Values = ()
    new: Values = ()
    old_ttl: Optional[int] = None  # -1 means the existing records have mixed TTLs
    ttl: Optional[int] = None

    @property
    def key(self) -> Key:
        return (self.name, self.rtype)

    def describe(self) -> str:
        old, new = ", ".join(self.old), ", ".join(self.new)
        if self.action == "create":
            return f"create {self.name} {self.rtype} {new}"
        if self.action == "delete":
            return f"delete {self.name} {self.rtype} (was {old})"
        parts = [new if self.old == self.new else f"{old} -> {new}"]
        if self.old_ttl != self.ttl:
            old_ttl = "mixed" if self.old_ttl is not None and self.old_ttl < 0 else self.old_ttl
            parts.append(f"ttl {old_ttl} -> {self.ttl}")
        return f"replace {self.name} {self.rtype}: {', '.join(parts)}"


@dataclass
class ZonePlan:
    zone: str  # label for logs, e.g. "powerdns:example.net."
    changes: List[Change]
    apply: Callable[[], None]


def diff_records(zone: str, desired: Dict[Key, Values], held: Set[Key], state: ZoneRecords, ttl: int) -> List[Change]:
    """Changes that turn `state` into `desired`, never touching blocked names or held keys."""
    blocked = sorted({name for name, _ in desired if name in state.blocked})
    if blocked:
        log.warning(
            "%s: skipping %d names that hold records this tool does not manage "
            "(CNAME, hand-made, proxied or disabled): %s",
            zone, len(blocked), ", ".join(blocked),
        )
    changes = []
    for key, values in sorted(desired.items()):
        name, rtype = key
        if name in state.blocked or key in held:
            continue
        current = state.current.get(key)
        if current is None:
            changes.append(Change("create", name, rtype, new=values))
        elif current != (values, ttl):
            changes.append(Change("replace", name, rtype, old=current[0], new=values, old_ttl=current[1], ttl=ttl))
    for key in sorted(state.current.keys() - desired.keys() - held):
        name, rtype = key
        if name not in state.blocked:
            changes.append(Change("delete", name, rtype, old=state.current[key][0]))
    return changes


def pdns_rrsets(changes: List[Change], ttl: int, comment: Optional[str] = None) -> List[dict]:
    """PowerDNS PATCH payload for `changes`; `comment` tags every rrset written."""
    rrsets = []
    for change in changes:
        if change.action == "delete":
            rrsets.append({"name": change.name, "type": change.rtype, "changetype": "DELETE"})
            continue
        rrset = {
            "name": change.name,
            "type": change.rtype,
            "ttl": ttl,
            "changetype": "REPLACE",
            "records": [{"content": value, "disabled": False} for value in change.new],
        }
        if comment:
            rrset["comments"] = [{"content": comment, "account": "netbox2dns"}]
        rrsets.append(rrset)
    return rrsets
