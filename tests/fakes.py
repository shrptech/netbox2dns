"""Fake NetBox, PowerDNS and Cloudflare clients for tests."""

import ipaddress
from types import SimpleNamespace

from cloudflare_client import CloudflareError
from pdns import PowerDNSError


def nb_ip(address, dns_name="", status="active", vrf=None, tags=()):
    return SimpleNamespace(
        address=address,
        dns_name=dns_name,
        status=SimpleNamespace(value=status),
        vrf=vrf,
        tags=[SimpleNamespace(name=t, slug=t.lower().replace(" ", "-")) for t in tags],
    )


def ptr(name, content, ttl=900, disabled=False):
    return {"name": name, "type": "PTR", "ttl": ttl, "records": [{"content": content, "disabled": disabled}]}


class FakeNetBox:
    def __init__(self, records, honour_filter=True):
        self.records = records
        self.honour_filter = honour_filter
        self.queries = []
        self.ipam = SimpleNamespace(ip_addresses=self)

    def filter(self, parent, vrf_id=None, status=None, **_):
        # The query netbox2dns must send: global table only, syncable statuses only.
        assert vrf_id == "null", vrf_id
        assert sorted(status) == ["active", "dhcp", "slaac"], status
        self.queries.append(parent)
        if not self.honour_filter:
            return list(self.records)
        net = ipaddress.ip_network(parent)
        return [
            r for r in self.records
            if ipaddress.ip_interface(r.address).ip in net and r.vrf is None and r.status.value in status
        ]


class FakePowerDNS:
    def __init__(self, zones, fail_get=(), fail_patch=()):
        self.zones = {name: {"kind": "Native", "rrsets": [], **z} for name, z in zones.items()}
        self.fail_get = set(fail_get)
        self.fail_patch = set(fail_patch)
        self.patches = {}

    @staticmethod
    def _id(name):
        return name.replace("/", "=2F")

    def _name(self, zone_id):
        return next(n for n in self.zones if self._id(n) == zone_id)

    def list_zones(self):
        return [{"name": n, "id": self._id(n), "kind": z["kind"]} for n, z in self.zones.items()]

    def get_zone(self, zone_id):
        name = self._name(zone_id)
        if name in self.fail_get:
            raise PowerDNSError("boom")
        return {"rrsets": self.zones[name]["rrsets"]}

    def patch_rrsets(self, zone_id, rrsets):
        name = self._name(zone_id)
        if name in self.fail_patch:
            raise PowerDNSError("boom")
        self.patches[name] = rrsets


class FakeCloudflare:
    def __init__(self, zones, fail=()):
        # zones: name without trailing dot -> list of record dicts
        self.zones = zones
        self.fail = set(fail)
        self.batches = {}
        self.groups = {}

    def zone_id(self, name):
        name = name.rstrip(".")
        if name not in self.zones or name in self.fail:
            raise CloudflareError(f"zone {name} not found")
        return "id-" + name

    def list_records(self, zone_id):
        return self.zones[zone_id[3:]]

    def batch(self, zone_id, groups):
        groups = [(list(d), list(p)) for d, p in groups]
        self.groups[zone_id[3:]] = groups
        self.batches[zone_id[3:]] = {
            "deletes": [i for d, _ in groups for i in d],
            "posts": [p for _, posts in groups for p in posts],
        }


def cf_record(name, rtype, content, record_id, comment="managed by netbox2dns", proxied=False, ttl=900):
    return {"id": record_id, "name": name, "type": rtype, "content": content,
            "comment": comment, "proxied": proxied, "ttl": ttl}
