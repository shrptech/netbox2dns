import pytest

from config import Config, ConfigError
from fakes import FakeCloudflare, FakeNetBox, FakePowerDNS, cf_record, nb_ip, ptr
from forward import MARKER
from main import Options, run

BASE_CONFIG = {
    "netbox_url": "https://netbox.example.net",
    "pdns_url": "http://localhost:8081/api/v1",
    "prefixes": ["198.51.100.0/24", "2001:db8::/33"],
    "fallback_domain": "cust.example.net",
    "forward_zones": [
        {"name": "example.net", "provider": "powerdns"},
        {"name": "example.com", "provider": "cloudflare"},
    ],
}
V4_ZONE = "100.51.198.in-addr.arpa."
V6_ZONE = "8.b.d.0.1.0.0.2.ip6.arpa."
PDNS_FWD = "example.net."


def make_config(overrides=None):
    return Config.from_dict({**BASE_CONFIG, **(overrides or {})})


def rrset(name, rtype, *contents, tagged=True, ttl=900, disabled=False):
    return {
        "name": name,
        "type": rtype,
        "ttl": ttl,
        "records": [{"content": c, "disabled": disabled} for c in contents],
        "comments": [{"content": MARKER, "account": "netbox2dns"}] if tagged else [],
    }


def make_pdns(forward_rrsets=(), reverse=None):
    zones = {V4_ZONE: {"rrsets": reverse or []}, V6_ZONE: {"rrsets": []}, PDNS_FWD: {"rrsets": list(forward_rrsets)}}
    return FakePowerDNS(zones)


def sync(records, pdns, cf=None, cfg=None, **opts):
    opts.setdefault("allow_empty", True)
    return run(cfg or make_config(), FakeNetBox(records), pdns, Options(**opts), cf or FakeCloudflare({"example.com": []}))


def fwd_changes(pdns):
    return {
        (r["changetype"], r["name"], r["type"], tuple(x["content"] for x in r.get("records", [])))
        for r in pdns.patches.get(PDNS_FWD, [])
    }


# --------------------------------------------------------------------------- PowerDNS forward zones


def test_powerdns_creates_tagged_a_aaaa_and_fallback_records():
    pdns = make_pdns()
    records = [
        nb_ip("198.51.100.1/24", "host.example.net"),
        nb_ip("2001:db8::1/64", "host.example.net"),
        nb_ip("198.51.100.2/24", ""),
        nb_ip("198.51.100.3/24", "elsewhere.example.org"),
    ]
    assert sync(records, pdns) == 0
    assert fwd_changes(pdns) == {
        ("REPLACE", "host.example.net.", "A", ("198.51.100.1",)),
        ("REPLACE", "host.example.net.", "AAAA", ("2001:db8::1",)),
        ("REPLACE", "static-198-51-100-2.cust.example.net.", "A", ("198.51.100.2",)),
    }
    assert all(r["comments"][0]["content"] == MARKER for r in pdns.patches[PDNS_FWD])
    # The PTR side still runs alongside.
    assert ("REPLACE", "3.100.51.198.in-addr.arpa.") in {(r["changetype"], r["name"]) for r in pdns.patches[V4_ZONE]}


def test_powerdns_replaces_and_deletes_only_tagged_records():
    pdns = make_pdns([
        rrset("moved.example.net.", "A", "198.51.100.99"),
        rrset("gone.example.net.", "A", "198.51.100.50"),
        rrset("handmade.example.net.", "A", "192.0.2.1", tagged=False),
        rrset("ttl.example.net.", "A", "198.51.100.4", ttl=60),
    ])
    records = [nb_ip("198.51.100.1/24", "moved.example.net"), nb_ip("198.51.100.4/24", "ttl.example.net")]
    assert sync(records, pdns) == 0
    assert fwd_changes(pdns) == {
        ("REPLACE", "moved.example.net.", "A", ("198.51.100.1",)),
        ("REPLACE", "ttl.example.net.", "A", ("198.51.100.4",)),
        ("DELETE", "gone.example.net.", "A", ()),
    }


def test_powerdns_hand_made_or_cname_names_are_left_alone():
    pdns = make_pdns([
        rrset("handmade.example.net.", "A", "192.0.2.1", tagged=False),
        rrset("handmade.example.net.", "AAAA", "2001:db8::9"),  # ours, but the name is shared with a hand-made A
        {"name": "alias.example.net.", "type": "CNAME", "ttl": 900, "records": [{"content": "x.example.org."}]},
        rrset("off.example.net.", "A", "198.51.100.5", disabled=True),
    ])
    records = [
        nb_ip("198.51.100.1/24", "handmade.example.net"),
        nb_ip("198.51.100.2/24", "alias.example.net"),
        nb_ip("198.51.100.5/24", "off.example.net"),
    ]
    assert sync(records, pdns, only="forward") == 0
    assert PDNS_FWD not in pdns.patches


def test_shared_name_is_held_not_changed():
    pdns = make_pdns([rrset("shared.example.net.", "A", "198.51.100.1")])
    records = [nb_ip("198.51.100.1/24", "shared.example.net"), nb_ip("198.51.100.2/24", "shared.example.net")]
    assert sync(records, pdns, only="forward") == 0
    assert PDNS_FWD not in pdns.patches


def test_missing_powerdns_forward_zone_fails_but_others_continue():
    pdns = FakePowerDNS({V4_ZONE: {"rrsets": []}, V6_ZONE: {"rrsets": []}})
    cf = FakeCloudflare({"example.com": []})
    assert sync([nb_ip("198.51.100.1/24", "a.example.com")], pdns, cf) == 1
    assert "example.com" in cf.batches
    assert V4_ZONE in pdns.patches


# --------------------------------------------------------------------------- Cloudflare


def test_cloudflare_creates_dns_only_tagged_records():
    cf = FakeCloudflare({"example.com": []})
    assert sync([nb_ip("2001:db8::1/64", "web.example.com")], make_pdns(), cf, only="forward") == 0
    assert cf.batches["example.com"] == {
        "deletes": [],
        "posts": [{"name": "web.example.com", "type": "AAAA", "content": "2001:db8::1", "ttl": 900,
                   "proxied": False, "comment": MARKER}],
    }


def test_cloudflare_replace_delete_and_ttl_drift():
    cf = FakeCloudflare({"example.com": [
        cf_record("moved.example.com", "A", "198.51.100.99", "r1"),
        cf_record("gone.example.com", "A", "198.51.100.50", "r2"),
        cf_record("ttl.example.com", "A", "198.51.100.4", "r3", ttl=1),
        cf_record("same.example.com", "A", "198.51.100.5", "r4"),
    ]})
    records = [
        nb_ip("198.51.100.1/24", "moved.example.com"),
        nb_ip("198.51.100.4/24", "ttl.example.com"),
        nb_ip("198.51.100.5/24", "same.example.com"),
    ]
    assert sync(records, make_pdns(), cf, only="forward") == 0
    batch = cf.batches["example.com"]
    assert sorted(batch["deletes"]) == ["r1", "r2", "r3"]
    assert {(p["name"], p["content"]) for p in batch["posts"]} == {
        ("moved.example.com", "198.51.100.1"),
        ("ttl.example.com", "198.51.100.4"),
    }


@pytest.mark.parametrize(
    "existing",
    [
        cf_record("web.example.com", "A", "198.51.100.1", "r1", comment=None),
        cf_record("web.example.com", "A", "198.51.100.1", "r1", proxied=True),
        cf_record("web.example.com", "CNAME", "elsewhere.example.org", "r1"),
    ],
    ids=["untagged", "proxied", "cname"],
)
def test_cloudflare_leaves_records_it_does_not_own(existing):
    cf = FakeCloudflare({"example.com": [existing]})
    assert sync([nb_ip("198.51.100.7/24", "web.example.com")], make_pdns(), cf, only="forward") == 0
    assert cf.batches == {}


def test_cloudflare_zone_failure_does_not_stop_powerdns():
    cf = FakeCloudflare({"example.com": []}, fail=["example.com"])
    pdns = make_pdns()
    records = [nb_ip("198.51.100.1/24", "a.example.com"), nb_ip("198.51.100.2/24", "b.example.net")]
    assert sync(records, pdns, cf) == 1
    assert PDNS_FWD in pdns.patches and V4_ZONE in pdns.patches


# --------------------------------------------------------------------------- run options and limits


def test_only_flags():
    records = [nb_ip("198.51.100.1/24", "a.example.net")]
    pdns = make_pdns()
    assert sync(records, pdns, only="ptr") == 0
    assert PDNS_FWD not in pdns.patches and V4_ZONE in pdns.patches
    pdns = make_pdns()
    assert sync(records, pdns, only="forward") == 0
    assert PDNS_FWD in pdns.patches and V4_ZONE not in pdns.patches


def test_forward_deletes_count_towards_the_limit():
    stale = [rrset(f"old{i}.example.net.", "A", f"198.51.100.{i}") for i in range(10, 20)]
    pdns = make_pdns(stale)
    cfg = make_config({"max_deletes": 5})
    assert sync([nb_ip("198.51.100.1/24", "a.example.net")], pdns, cfg=cfg) == 1
    assert pdns.patches == {}


def test_dry_run_writes_nothing_anywhere():
    cf = FakeCloudflare({"example.com": []})
    pdns = make_pdns()
    records = [nb_ip("198.51.100.1/24", "a.example.com"), nb_ip("198.51.100.2/24", "b.example.net")]
    assert sync(records, pdns, cf, dry_run=True) == 0
    assert pdns.patches == {} and cf.batches == {}


# --------------------------------------------------------------------------- config


@pytest.mark.parametrize(
    "overrides, message",
    [
        ({"fallback_domain": "cust.example.org"}, "not inside any forward_zones"),
        ({"forward_zones": [{"name": "example.net", "provider": "route53"}]}, "provider"),
        ({"forward_zones": [{"name": "example.net", "provider": "powerdns"}] * 2}, "listed twice"),
        ({"forward_zones": [{"name": "146.248.185.in-addr.arpa", "provider": "powerdns"}]}, "not a valid forward zone"),
        ({"forward_zones": [{"name": "example.net"}]}, "exactly 'name' and 'provider'"),
        ({"forward_ttl": 30}, "forward_ttl"),
    ],
)
def test_forward_config_errors(overrides, message):
    with pytest.raises(ConfigError, match=message):
        make_config(overrides)


def test_no_forward_zones_means_no_fallback_requirement():
    cfg = make_config({"forward_zones": [], "fallback_domain": "anything.example.org"})
    assert cfg.forward_zones == ()
