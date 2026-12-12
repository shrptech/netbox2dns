import ipaddress
from pathlib import Path
from types import SimpleNamespace

import pytest

import names
from config import Config, ConfigError
from main import Options, run
from fakes import FakeNetBox, FakePowerDNS, nb_ip, ptr

ROOT = Path(__file__).resolve().parent.parent

BASE_CONFIG = {
    "netbox_url": "https://netbox.example.net",
    "pdns_url": "http://localhost:8081/api/v1",
    "prefixes": ["10.20.0.0/16", "198.51.100.0/24", "2001:db8::/33", "203.0.113.64/26"],
    "classless_zones": [{"zone": "64-127.113.0.203.in-addr.arpa", "prefix": "203.0.113.64/26"}],
    "fallback_domain": "cust.example.net",
}

V4_ZONE = "100.51.198.in-addr.arpa."
V4_PRIVATE_ZONE = "20.10.in-addr.arpa."
V6_ZONE = "8.b.d.0.1.0.0.2.ip6.arpa."
CLASSLESS_ZONE = "64-127.113.0.203.in-addr.arpa."


def make_config(overrides=None, **kwargs):
    return Config.from_dict({**BASE_CONFIG, **(overrides or {}), **kwargs})


def standard_zones(**rrsets):
    names = {"v4": V4_ZONE, "private": V4_PRIVATE_ZONE, "v6": V6_ZONE, "classless": CLASSLESS_ZONE}
    return {zone: {"rrsets": rrsets.get(key, [])} for key, zone in names.items()}


def changes(pdns, zone):
    return {(r["changetype"], r["name"], r.get("records", [{}])[0].get("content")) for r in pdns.patches.get(zone, [])}


def sync(records, pdns, cfg=None, honour_filter=True, **opts):
    opts.setdefault("allow_empty", True)
    return run(cfg or make_config(), FakeNetBox(records, honour_filter), pdns, Options(**opts))


# --------------------------------------------------------------------------- helpers


def test_find_zone_respects_label_boundaries():
    zones = ["20.10.in-addr.arpa.", "10.20.10.in-addr.arpa."]
    assert names.find_zone("5.0.20.10.in-addr.arpa.", zones) == "20.10.in-addr.arpa."
    assert names.find_zone("5.10.20.10.in-addr.arpa.", zones) == "10.20.10.in-addr.arpa."
    assert names.find_zone("5.0.0.192.in-addr.arpa.", zones) is None


@pytest.mark.parametrize("ip", ["198.51.100.7", "10.20.0.1", "2001:db8::1", "2001:db8:7fff::abcd"])
def test_ptr_name_round_trip(ip):
    addr = ipaddress.ip_address(ip)
    assert names.ptr_name_to_ip(addr.reverse_pointer + ".") == addr


@pytest.mark.parametrize(
    "name",
    [
        "100.51.198.in-addr.arpa.",
        "5.0/26.100.51.198.in-addr.arpa.",
        "256.100.51.198.in-addr.arpa.",
        "05.100.51.198.in-addr.arpa.",
        "x." + "0." * 31 + "ip6.arpa.",
        "0x." + "0." * 31 + "ip6.arpa.",
    ],
)
def test_ptr_name_to_ip_rejects_non_addresses(name):
    assert names.ptr_name_to_ip(name) is None


def test_reverse_zone_network():
    assert names.reverse_zone_network("100.51.198.in-addr.arpa.") == ipaddress.ip_network("198.51.100.0/24")
    assert names.reverse_zone_network(V6_ZONE) == ipaddress.ip_network("2001:db8::/32")
    assert names.reverse_zone_network(CLASSLESS_ZONE) is None


def test_classless_zone_names():
    zone = make_config().classless_zones[0]
    assert zone.ptr_name(ipaddress.ip_address("203.0.113.70")) == "70." + CLASSLESS_ZONE
    assert zone.name_to_ip("70." + CLASSLESS_ZONE) == ipaddress.ip_address("203.0.113.70")
    assert zone.name_to_ip("5." + CLASSLESS_ZONE) is None  # outside 203.0.113.64/26
    assert zone.name_to_ip("x." + CLASSLESS_ZONE) is None


@pytest.mark.parametrize(
    "raw, expected",
    [("Host.Example.NO.", "host.example.no."), ("", None), (None, None), ("not a name", None), ("bløtekake.no", None)],
)
def test_normalize_name(raw, expected):
    assert names.normalize_name(raw) == expected


# --------------------------------------------------------------------------- config


def test_example_config_loads():
    cfg = Config.load(ROOT / "config.example.yaml")
    assert cfg.ptr_ttl == 900 and cfg.max_deletes == 50 and cfg.max_replaces == 50
    assert cfg.classless_zones == ()


@pytest.mark.parametrize(
    "overrides, message",
    [
        ({"prefixes": ["0.0.0.0/0"]}, "too broad"),
        ({"prefixes": ["10.0.0.0/33"]}, "bad prefix"),
        ({"ptr_ttl": True}, "ptr_ttl"),
        ({"max_deletes": 1.5}, "max_deletes"),
        ({1: "x"}, "unknown keys: 1"),
        ({"ptr_tll": 5}, "unknown keys: ptr_tll"),
        ({"pdns_url": "ftp://x"}, "pdns_url"),
        ({"netbox_url": ""}, "'netbox_url' is required"),
        ({"fallback_domain": "not a domain"}, "fallback_domain"),
        ({"classless_zones": [{"zone": "64-127.113.0.203.in-addr.arpa", "prefix": "192.0.2.64/26"}]}, "not inside"),
        ({"classless_zones": [{"zone": "64-127.99.0.203.in-addr.arpa", "prefix": "203.0.113.64/26"}]}, "directly below"),
        ({"classless_zones": [{"zone": "x", "prefix": "203.0.113.0/24"}]}, "/25 to /32"),
        (
            {
                "classless_zones": [
                    {"zone": "64-127.113.0.203.in-addr.arpa", "prefix": "203.0.113.64/26"},
                    {"zone": "64-95.113.0.203.in-addr.arpa", "prefix": "203.0.113.64/27"},
                ]
            },
            "overlaps",
        ),
    ],
)
def test_config_errors(overrides, message):
    with pytest.raises(ConfigError, match=message):
        make_config(overrides)


# --------------------------------------------------------------------------- run


def test_create_replace_delete_and_leave_unmanaged_alone():
    pdns = FakePowerDNS(
        standard_zones(
            v4=[
                ptr("2.100.51.198.in-addr.arpa.", "old.example.net."),
                ptr("3.100.51.198.in-addr.arpa.", "gone.example.net."),
                ptr("4.100.51.198.in-addr.arpa.", "same.example.net."),
                ptr("5.100.51.198.in-addr.arpa.", "ttl.example.net.", ttl=60),
            ],
        )
        | {"2.0.192.in-addr.arpa.": {"rrsets": [ptr("9.2.0.192.in-addr.arpa.", "manual.example.org.")]}}
    )
    records = [
        nb_ip("198.51.100.1/24", "New.Example.NET"),
        nb_ip("198.51.100.2/24", "renamed.example.net"),
        nb_ip("198.51.100.4/24", "same.example.net"),
        nb_ip("198.51.100.5/24", "ttl.example.net"),
        nb_ip("2001:db8::1/64", ""),
    ]
    assert sync(records, pdns) == 0
    assert changes(pdns, V4_ZONE) == {
        ("REPLACE", "1.100.51.198.in-addr.arpa.", "new.example.net."),
        ("REPLACE", "2.100.51.198.in-addr.arpa.", "renamed.example.net."),
        ("REPLACE", "5.100.51.198.in-addr.arpa.", "ttl.example.net."),
        ("DELETE", "3.100.51.198.in-addr.arpa.", None),
    }
    v6_ptr = ipaddress.ip_address("2001:db8::1").reverse_pointer + "."
    assert changes(pdns, V6_ZONE) == {("REPLACE", v6_ptr, "static-2001-db8--1.cust.example.net.")}
    assert "2.0.192.in-addr.arpa." not in pdns.patches


def test_dry_run_applies_nothing():
    pdns = FakePowerDNS(standard_zones())
    assert sync([nb_ip("198.51.100.1/24", "a.example.net")], pdns, dry_run=True) == 0
    assert pdns.patches == {}


def test_classless_zone_gets_the_ptr():
    stale = ptr("100." + CLASSLESS_ZONE, "stale.example.net.")
    pdns = FakePowerDNS(standard_zones(classless=[stale]))
    assert sync([nb_ip("203.0.113.70/26", "c.example.net")], pdns) == 0
    assert changes(pdns, CLASSLESS_ZONE) == {
        ("REPLACE", "70." + CLASSLESS_ZONE, "c.example.net."),
        ("DELETE", "100." + CLASSLESS_ZONE, None),
    }


def test_missing_classless_zone_aborts():
    zones = standard_zones()
    del zones[CLASSLESS_ZONE]
    pdns = FakePowerDNS(zones)
    assert sync([nb_ip("198.51.100.1/24", "a.example.net")], pdns) == 1
    assert pdns.patches == {}


def test_unconfigured_classless_zone_is_ignored():
    other = "0-63.113.0.203.in-addr.arpa."
    pdns = FakePowerDNS(standard_zones() | {other: {"rrsets": [ptr("5." + other, "x.example.net.")]}})
    assert sync([nb_ip("198.51.100.1/24", "a.example.net")], pdns) == 0
    assert other not in pdns.patches


def test_delete_limit_counts_across_zones_and_blocks_everything():
    v4 = [ptr(f"{i}.100.51.198.in-addr.arpa.", "x.example.net.") for i in range(1, 31)]
    private = [ptr(f"{i}.0.20.10.in-addr.arpa.", "x.example.net.") for i in range(1, 31)]
    pdns = FakePowerDNS(standard_zones(v4=v4, private=private))
    assert sync([nb_ip("2001:db8::1/64", "a.example.net")], pdns) == 1
    assert pdns.patches == {}
    assert sync([nb_ip("2001:db8::1/64", "a.example.net")], pdns, max_deletes=60) == 0
    assert len(pdns.patches[V4_ZONE]) == 30


def test_replace_limit():
    v4 = [ptr(f"{i}.100.51.198.in-addr.arpa.", "old.example.net.") for i in range(1, 4)]
    pdns = FakePowerDNS(standard_zones(v4=v4))
    records = [nb_ip(f"198.51.100.{i}/24", "new.example.net") for i in range(1, 4)]
    assert sync(records, pdns, cfg=make_config(max_replaces=2)) == 1
    assert pdns.patches == {}


def test_empty_prefix_aborts_unless_allowed():
    pdns = FakePowerDNS(standard_zones(v4=[ptr("1.100.51.198.in-addr.arpa.", "x.example.net.")]))
    assert sync([], pdns, allow_empty=False) == 1
    assert pdns.patches == {}


def test_failing_zone_does_not_stop_others():
    pdns = FakePowerDNS(standard_zones(), fail_get=[V4_PRIVATE_ZONE], fail_patch=[V4_ZONE])
    records = [
        nb_ip("10.20.0.1/16", "a.example.net"),
        nb_ip("198.51.100.1/24", "b.example.net"),
        nb_ip("2001:db8::1/64", "c.example.net"),
    ]
    assert sync(records, pdns) == 1
    assert V6_ZONE in pdns.patches


def test_secondary_zone_is_not_written():
    zones = standard_zones()
    zones[V4_ZONE]["kind"] = "Slave"
    pdns = FakePowerDNS(zones)
    assert sync([nb_ip("198.51.100.1/24", "a.example.net")], pdns) == 1  # wanted PTRs can't be published
    assert V4_ZONE not in pdns.patches


def test_netbox_ignoring_filters_cannot_widen_scope():
    pdns = FakePowerDNS(standard_zones() | {"2.0.192.in-addr.arpa.": {"rrsets": []}})
    records = [nb_ip("192.0.2.9/24", "evil.example.net"), nb_ip("198.51.100.1/24", "a.example.net")]
    assert sync(records, pdns, honour_filter=False) == 0
    assert "2.0.192.in-addr.arpa." not in pdns.patches


def test_vrf_and_status_scope():
    existing = [
        ptr("1.100.51.198.in-addr.arpa.", "reserved.example.net."),
        ptr("2.100.51.198.in-addr.arpa.", "vrf.example.net."),
    ]
    pdns = FakePowerDNS(standard_zones(v4=existing))
    records = [
        nb_ip("198.51.100.1/24", "reserved.example.net", status="reserved"),
        nb_ip("198.51.100.2/24", "vrf.example.net", vrf=SimpleNamespace(id=1)),
        nb_ip("198.51.100.3/24", "dhcp.example.net", status="dhcp"),
    ]
    assert sync(records, pdns) == 0
    assert changes(pdns, V4_ZONE) == {
        ("DELETE", "1.100.51.198.in-addr.arpa.", None),
        ("DELETE", "2.100.51.198.in-addr.arpa.", None),
        ("REPLACE", "3.100.51.198.in-addr.arpa.", "dhcp.example.net."),
    }


def test_disabled_and_cname_names_are_left_alone():
    existing = [
        ptr("1.100.51.198.in-addr.arpa.", "off.example.net.", disabled=True),
        {"name": "2.100.51.198.in-addr.arpa.", "type": "CNAME", "ttl": 900, "records": [{"content": "2.0/25.x."}]},
        ptr("3.100.51.198.in-addr.arpa.", "off-and-gone.example.net.", disabled=True),
    ]
    pdns = FakePowerDNS(standard_zones(v4=existing))
    records = [nb_ip("198.51.100.1/24", "a.example.net"), nb_ip("198.51.100.2/24", "b.example.net")]
    assert sync(records, pdns) == 0
    assert V4_ZONE not in pdns.patches


def test_conflicting_names_hold_the_ptr():
    pdns = FakePowerDNS(standard_zones(v4=[ptr("1.100.51.198.in-addr.arpa.", "old.example.net.")]))
    records = [nb_ip("198.51.100.1/24", "a.example.net"), nb_ip("198.51.100.1/32", "b.example.net")]
    assert sync(records, pdns) == 0
    assert V4_ZONE not in pdns.patches


def test_duplicate_prefers_real_name_over_blank():
    pdns = FakePowerDNS(standard_zones())
    records = [nb_ip("198.51.100.1/24", "a.example.net"), nb_ip("198.51.100.1/32", "")]
    assert sync(records, pdns) == 0
    assert changes(pdns, V4_ZONE) == {("REPLACE", "1.100.51.198.in-addr.arpa.", "a.example.net.")}


def test_invalid_dns_name_uses_fallback():
    pdns = FakePowerDNS(standard_zones())
    assert sync([nb_ip("198.51.100.7/24", "bad name!")], pdns) == 0
    assert changes(pdns, V4_ZONE) == {
        ("REPLACE", "7.100.51.198.in-addr.arpa.", "static-198-51-100-7.cust.example.net.")
    }


# --------------------------------------------------------------------------- review fixes


def test_ip_without_a_reverse_zone_fails_the_run():
    zones = standard_zones()
    del zones[V4_PRIVATE_ZONE]
    pdns = FakePowerDNS(zones)
    records = [nb_ip("10.20.0.1/16", "a.example.net"), nb_ip("198.51.100.1/24", "b.example.net")]
    assert sync(records, pdns) == 1
    assert V4_ZONE in pdns.patches  # the rest is still applied


@pytest.mark.parametrize("honour_filter", [True, False], ids=["netbox-filters", "netbox-ignores-filters"])
def test_vrf_and_status_scope_even_if_netbox_ignores_filters(honour_filter):
    pdns = FakePowerDNS(standard_zones(v4=[ptr("1.100.51.198.in-addr.arpa.", "reserved.example.net.")]))
    records = [
        nb_ip("198.51.100.1/24", "reserved.example.net", status="reserved"),
        nb_ip("198.51.100.2/24", "vrf.example.net", vrf=SimpleNamespace(id=1)),
        nb_ip("198.51.100.3/24", "ok.example.net"),
    ]
    assert sync(records, pdns, honour_filter=honour_filter) == 0
    assert changes(pdns, V4_ZONE) == {
        ("DELETE", "1.100.51.198.in-addr.arpa.", None),
        ("REPLACE", "3.100.51.198.in-addr.arpa.", "ok.example.net."),
    }


def test_slash_style_classless_zone_uses_the_escaped_zone_id():
    zone = "64/26.113.0.203.in-addr.arpa."
    cfg = make_config(classless_zones=[{"zone": zone, "prefix": "203.0.113.64/26"}])
    zones = standard_zones()
    del zones[CLASSLESS_ZONE]
    zones[zone] = {"rrsets": []}
    pdns = FakePowerDNS(zones)
    assert sync([nb_ip("203.0.113.70/26", "c.example.net")], pdns, cfg=cfg) == 0
    assert changes(pdns, zone) == {("REPLACE", "70." + zone, "c.example.net.")}


def test_hosted_classless_parent_is_never_touched():
    parent = "113.0.203.in-addr.arpa."
    cname = {"name": "70." + parent, "type": "CNAME", "ttl": 900, "records": [{"content": "70." + CLASSLESS_ZONE}]}
    stray = ptr("71." + parent, "stray.example.net.")  # inside the classless prefix, but in the parent
    pdns = FakePowerDNS(standard_zones() | {parent: {"rrsets": [cname, stray]}})
    assert sync([nb_ip("203.0.113.70/26", "c.example.net")], pdns) == 0
    assert parent not in pdns.patches
    assert CLASSLESS_ZONE in pdns.patches


def test_ttl_only_change_is_described_clearly():
    pdns = FakePowerDNS(standard_zones(v4=[ptr("1.100.51.198.in-addr.arpa.", "a.example.net.", ttl=3600)]))
    from records import Change

    change = Change("replace", "1.100.51.198.in-addr.arpa.", "PTR", old=("a.example.net.",), new=("a.example.net.",), old_ttl=3600, ttl=900)
    assert change.describe() == "replace 1.100.51.198.in-addr.arpa. PTR: a.example.net., ttl 3600 -> 900"
    mixed = Change("replace", "x.", "A", old=("1.2.3.4",), new=("1.2.3.5",), old_ttl=-1, ttl=900)
    assert mixed.describe() == "replace x. A: 1.2.3.4 -> 1.2.3.5, ttl mixed -> 900"
    assert sync([nb_ip("198.51.100.1/24", "a.example.net")], pdns) == 0
    assert changes(pdns, V4_ZONE) == {("REPLACE", "1.100.51.198.in-addr.arpa.", "a.example.net.")}


def test_overlong_names_use_the_fallback():
    long_name = ".".join(["a" * 60] * 5) + ".example.net"  # > 253 characters
    assert names.normalize_name(long_name) is None
