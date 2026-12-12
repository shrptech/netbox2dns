"""Minimal client for the PowerDNS Authoritative HTTP API."""

from __future__ import annotations

from typing import Any

import requests


# Zone kinds this tool may write to. Secondary (Slave/Consumer) zones are
# overwritten by the next transfer, and Producer zones are catalogs.
WRITABLE_ZONE_KINDS = frozenset({"native", "master", "primary"})


def is_writable(zone: dict) -> bool:
    return str(zone.get("kind", "")).lower() in WRITABLE_ZONE_KINDS


class PowerDNSError(RuntimeError):
    """Raised when the PowerDNS API returns a non-2xx response."""


class PowerDNS:
    def __init__(
        self,
        base_url: str,
        api_key: str,
        server_id: str = "localhost",
        timeout: float = 30.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.server_id = server_id
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({"X-API-Key": api_key, "Accept": "application/json"})

    def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        url = f"{self.base_url}/servers/{self.server_id}{path}"
        resp = self.session.request(method, url, timeout=self.timeout, **kwargs)
        if not resp.ok:
            try:
                body = resp.json()
                detail = body.get("error", resp.text) if isinstance(body, dict) else resp.text
            except ValueError:
                detail = resp.text
            raise PowerDNSError(f"{method} {url} -> {resp.status_code}: {detail}")
        if resp.status_code == 204 or not resp.content:
            return None
        return resp.json()

    def list_zones(self) -> list[dict]:
        return self._request("GET", "/zones")

    def get_zone(self, zone_id: str) -> dict:
        """Fetch a zone including its rrsets. Use the zone's ``id`` from list_zones()."""
        return self._request("GET", f"/zones/{zone_id}")

    def patch_rrsets(self, zone_id: str, rrsets: list[dict]) -> None:
        self._request("PATCH", f"/zones/{zone_id}", json={"rrsets": rrsets})
