"""End-to-end tests of main(): exit codes, secrets and warnings."""

import logging
from types import SimpleNamespace

import pynetbox
import pytest
import yaml

import main
from fakes import FakeCloudflare, FakeNetBox, FakePowerDNS, nb_ip, ptr

V4_ZONE = "100.51.198.in-addr.arpa."
CONFIG = {
    "netbox_url": "https://netbox.example.net",
    "pdns_url": "http://localhost:8081/api/v1",
    "prefixes": ["198.51.100.0/24"],
    "fallback_domain": "cust.example.net",
}


@pytest.fixture
def env(tmp_path, monkeypatch):
    """Isolated config, env file location, environment and fake API clients."""
    for name in ("NETBOX_TOKEN", "PDNS_API_KEY", "CLOUDFLARE_API_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(main, "DEFAULT_ENV_FILE", tmp_path / ".env")

    state = SimpleNamespace(
        records=[nb_ip("198.51.100.1/24", "a.example.net")],
        pdns=FakePowerDNS({V4_ZONE: {"rrsets": []}, "example.net.": {"rrsets": []}}),
        cf=FakeCloudflare({"example.com": []}),
        tokens={},
        nb=None,
    )

    def fake_netbox(url, token):
        state.tokens["netbox"] = token
        state.nb = state.nb or FakeNetBox(state.records)
        return state.nb

    def fake_pdns(url, key, timeout):
        state.tokens["pdns"] = key
        return state.pdns

    def fake_cf(token, timeout):
        state.tokens["cloudflare"] = token
        return state.cf

    monkeypatch.setattr(main.pynetbox, "api", fake_netbox)
    monkeypatch.setattr(main, "PowerDNS", fake_pdns)
    monkeypatch.setattr(main, "Cloudflare", fake_cf)

    def run(*args, config=None, env_text=None):
        cfg_path = tmp_path / "config.yaml"
        cfg_path.write_text(yaml.safe_dump({**CONFIG, **(config or {})}))
        if env_text is not None:
            env_path = tmp_path / ".env"
            env_path.write_text(env_text)
            env_path.chmod(0o600)
        return main.main(["-c", str(cfg_path), *args])

    state.run = run
    return state


def test_config_error_exits_2(env):
    assert env.run(config={"ptr_ttl": "soon"}) == 2


def test_missing_secret_exits_2(env, caplog):
    assert env.run() == 2
    assert "missing required environment variable NETBOX_TOKEN" in caplog.text


def test_env_file_supplies_secrets_and_real_environment_wins(env, monkeypatch):
    monkeypatch.setenv("NETBOX_TOKEN", "from-environment")
    assert env.run(env_text="NETBOX_TOKEN=from-file\nPDNS_API_KEY=pdns-from-file\n") == 0
    assert env.tokens == {"netbox": "from-environment", "pdns": "pdns-from-file"}
    assert V4_ZONE in env.pdns.patches


def test_bad_env_file_exits_2(env):
    assert env.run(env_text="NETBOX_TOKEN='unterminated\n") == 2


def test_only_ptr_does_not_need_cloudflare_token(env, monkeypatch):
    monkeypatch.setenv("NETBOX_TOKEN", "t")
    monkeypatch.setenv("PDNS_API_KEY", "k")
    forward = {"forward_zones": [{"name": "example.net", "provider": "cloudflare"}]}
    assert env.run("--only", "ptr", config=forward) == 0
    assert "cloudflare" not in env.tokens
    assert env.run(config=forward) == 2  # without --only ptr the token is required


def test_only_forward_without_forward_zones_warns(env, monkeypatch, caplog):
    monkeypatch.setenv("NETBOX_TOKEN", "t")
    monkeypatch.setenv("PDNS_API_KEY", "k")
    assert env.run("--only", "forward") == 0
    assert "no forward_zones are configured" in caplog.text
    assert env.pdns.patches == {}


def test_plain_http_to_a_remote_host_warns(env, monkeypatch, caplog):
    monkeypatch.setenv("NETBOX_TOKEN", "t")
    monkeypatch.setenv("PDNS_API_KEY", "k")
    with caplog.at_level(logging.WARNING, logger="netbox2dns"):
        assert env.run("--dry-run", config={"netbox_url": "http://netbox.example.net"}) == 0
    assert "netbox_url uses plain http" in caplog.text
    assert "pdns_url" not in caplog.text  # localhost is fine


def test_dry_run_over_the_limit_exits_1(env, monkeypatch):
    monkeypatch.setenv("NETBOX_TOKEN", "t")
    monkeypatch.setenv("PDNS_API_KEY", "k")
    env.pdns.zones[V4_ZONE]["rrsets"] = [ptr(f"{i}.100.51.198.in-addr.arpa.", "x.example.net.") for i in range(2, 6)]
    assert env.run("--dry-run", "--max-deletes", "3") == 1
    assert env.run("--dry-run", "--max-deletes", "4") == 0
    assert env.pdns.patches == {}


def test_netbox_maintenance_page_exits_1_without_traceback(env, monkeypatch, caplog):
    monkeypatch.setenv("NETBOX_TOKEN", "t")
    monkeypatch.setenv("PDNS_API_KEY", "k")
    response = SimpleNamespace(request=SimpleNamespace(body=None), url="https://netbox.example.net/api/")

    class MaintenanceNetBox(FakeNetBox):
        def filter(self, parent, **kwargs):
            raise pynetbox.ContentError(response)

    env.nb = MaintenanceNetBox([])
    assert env.run() == 1
    assert "invalid (non-json) data" in caplog.text
    assert env.pdns.patches == {}
