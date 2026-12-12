"""Minimal client for the Cloudflare v4 DNS API."""

from __future__ import annotations

from typing import Any, List

import requests

API_URL = "https://api.cloudflare.com/client/v4"
PAGE_SIZE = 500
# Cloudflare caps how many changes one batch request may hold (200 on the
# smallest plans). Larger change sets are split, and are then not atomic.
BATCH_LIMIT = 200


class CloudflareError(RuntimeError):
    """Raised when the Cloudflare API reports a failure."""


class Cloudflare:
    def __init__(self, api_token: str, timeout: float = 30.0, base_url: str = API_URL) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({"Authorization": f"Bearer {api_token}", "Accept": "application/json"})

    def _request(self, method: str, path: str, **kwargs: Any) -> dict:
        resp = self.session.request(method, f"{self.base_url}{path}", timeout=self.timeout, **kwargs)
        try:
            body = resp.json()
        except ValueError:
            body = None
        if not resp.ok or not isinstance(body, dict) or not body.get("success"):
            errors = body.get("errors") if isinstance(body, dict) else None
            if errors:
                detail = "; ".join(f"{e.get('code')}: {e.get('message')}" for e in errors if isinstance(e, dict))
            else:
                detail = resp.text[:200]
            raise CloudflareError(f"{method} {path} -> {resp.status_code}: {detail}")
        return body

    def zone_id(self, name: str) -> str:
        """The id of the zone called `name` (trailing dot optional)."""
        zones = self._request("GET", "/zones", params={"name": name.rstrip(".")})["result"]
        if len(zones) != 1:
            raise CloudflareError(f"zone {name} not found (is the API token allowed to read it?)")
        return zones[0]["id"]

    def list_records(self, zone_id: str) -> List[dict]:
        records: List[dict] = []
        page = 1
        while True:
            body = self._request(
                "GET", f"/zones/{zone_id}/dns_records", params={"page": page, "per_page": PAGE_SIZE}
            )
            records.extend(body["result"])
            if page >= (body.get("result_info") or {}).get("total_pages", 1):
                return records
            page += 1

    def batch(self, zone_id: str, deletes: List[str], posts: List[dict]) -> None:
        """Delete record ids and create records; each request is applied atomically."""
        operations = [("deletes", {"id": record_id}) for record_id in deletes] + [("posts", p) for p in posts]
        for start in range(0, len(operations), BATCH_LIMIT):
            payload: dict = {"deletes": [], "posts": []}
            for kind, item in operations[start : start + BATCH_LIMIT]:
                payload[kind].append(item)
            self._request("POST", f"/zones/{zone_id}/dns_records/batch", json=payload)
