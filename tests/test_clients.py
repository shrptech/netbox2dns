"""Tests for the PowerDNS and Cloudflare API clients, using a fake HTTP session."""

import json

import pytest

import cloudflare_client
from cloudflare_client import Cloudflare, CloudflareError
from pdns import PowerDNS, PowerDNSError


class FakeResponse:
    def __init__(self, status=200, body=None, text=None):
        self.status_code = status
        self.ok = status < 400
        self._body = body
        self.text = text if text is not None else ("" if body is None else json.dumps(body))
        self.content = self.text.encode()

    def json(self):
        if self._body is None:
            raise ValueError("no JSON")
        return self._body


class FakeSession:
    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []
        self.headers = {}

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        return self.responses.pop(0)


def ok(result, **extra):
    return FakeResponse(body={"success": True, "errors": [], "result": result, **extra})


# --------------------------------------------------------------------------- PowerDNS


def make_pdns(*responses):
    client = PowerDNS("http://pdns.example.net/api/v1/", "key", timeout=5)
    client.session = FakeSession(*responses)
    return client


def test_pdns_urls_ids_and_timeout():
    client = make_pdns(FakeResponse(body=[]), FakeResponse(body={"rrsets": []}), FakeResponse(status=204))
    client.list_zones()
    client.get_zone("64=2F26.113.0.203.in-addr.arpa.")
    client.patch_rrsets("example.net.", [{"name": "a.example.net."}])
    (m1, u1, k1), (m2, u2, _), (m3, u3, k3) = client.session.calls
    assert (m1, u1) == ("GET", "http://pdns.example.net/api/v1/servers/localhost/zones")
    assert u2.endswith("/zones/64=2F26.113.0.203.in-addr.arpa.")
    assert (m3, k3["json"]) == ("PATCH", {"rrsets": [{"name": "a.example.net."}]})
    assert k1["timeout"] == 5


@pytest.mark.parametrize(
    "response, message",
    [
        (FakeResponse(status=422, body={"error": "RRset a.example.net. IN A: Conflicts with CNAME"}), "Conflicts"),
        (FakeResponse(status=500, body=["not", "a", "dict"]), "500"),
        (FakeResponse(status=502, text="<html>Bad Gateway</html>"), "Bad Gateway"),
    ],
)
def test_pdns_errors(response, message):
    with pytest.raises(PowerDNSError, match=message):
        make_pdns(response).list_zones()


# --------------------------------------------------------------------------- Cloudflare


def make_cf(*responses):
    client = Cloudflare("token")
    client.session = FakeSession(*responses)
    return client


def test_cf_zone_id():
    assert make_cf(ok([{"id": "z1"}])).zone_id("example.com.") == "z1"
    with pytest.raises(CloudflareError, match="not found"):
        make_cf(ok([])).zone_id("example.com")
    with pytest.raises(CloudflareError, match="matches 2 zones"):
        make_cf(ok([{"id": "z1"}, {"id": "z2"}])).zone_id("example.com")


def test_cf_zone_lookup_strips_trailing_dot():
    client = make_cf(ok([{"id": "z1"}]))
    client.zone_id("example.com.")
    assert client.session.calls[0][2]["params"] == {"name": "example.com"}


def test_cf_pagination_with_total_pages():
    client = make_cf(
        ok([{"id": 1}], result_info={"total_pages": 3}),
        ok([{"id": 2}], result_info={"total_pages": 3}),
        ok([{"id": 3}], result_info={"total_pages": 3}),
    )
    assert [r["id"] for r in client.list_records("z")] == [1, 2, 3]
    assert [c[2]["params"]["page"] for c in client.session.calls] == [1, 2, 3]


def test_cf_pagination_without_result_info(monkeypatch):
    monkeypatch.setattr(cloudflare_client, "PAGE_SIZE", 2)
    client = make_cf(ok([{"id": 1}, {"id": 2}]), ok([{"id": 3}]))
    assert [r["id"] for r in client.list_records("z")] == [1, 2, 3]


def test_cf_batch_never_splits_a_change(monkeypatch):
    monkeypatch.setattr(cloudflare_client, "BATCH_LIMIT", 5)
    client = make_cf(ok({}), ok({}), ok({}))
    groups = [([f"old{i}", f"old{i}b"], [{"content": f"new{i}"}]) for i in range(3)]  # 3 operations each
    client.batch("z", groups)
    payloads = [c[2]["json"] for c in client.session.calls]
    assert len(payloads) == 3
    for i, payload in enumerate(payloads):
        assert payload == {"deletes": [{"id": f"old{i}"}, {"id": f"old{i}b"}], "posts": [{"content": f"new{i}"}]}


def test_cf_batch_packs_small_changes_together():
    client = make_cf(ok({}))
    client.batch("z", [(["a"], [{"content": "1"}]), ([], [{"content": "2"}])])
    assert client.session.calls[0][2]["json"] == {"deletes": [{"id": "a"}], "posts": [{"content": "1"}, {"content": "2"}]}


def test_cf_batch_with_nothing_sends_nothing():
    client = make_cf()
    client.batch("z", [])
    assert client.session.calls == []


@pytest.mark.parametrize(
    "response, message",
    [
        (FakeResponse(status=403, body={"success": False, "errors": [{"code": 10000, "message": "Authentication error"}]}), "10000: Authentication error"),
        (FakeResponse(status=200, body={"success": False, "errors": []}), "200"),
        (FakeResponse(status=429, text="rate limited"), "rate limited"),
    ],
)
def test_cf_errors(response, message):
    with pytest.raises(CloudflareError, match=message):
        make_cf(response).zone_id("example.com")
