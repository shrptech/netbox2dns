"""Minimal client for the Cloudflare v4 DNS API."""

from __future__ import annotations

from typing import Any, List, Sequence, Tuple

import requests

API_URL = "https://api.cloudflare.com/client/v4"
PAGE_SIZE = 500
# Operations per batch request: 200 on the Free plan, 3,500 on paid plans.
# Larger change sets are split between requests, and are then not atomic as a
# whole; each change's delete and create always stay in the same request.
BATCH_LIMIT = 200

# (record ids to delete, records to create) for one logical change
ChangeGroup = Tuple[Sequence[str], Sequence[dict]]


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
        if not zones:
            raise CloudflareError(f"zone {name} not found (is the API token allowed to read it?)")
        if len(zones) > 1:
            raise CloudflareError(f"zone name {name} matches {len(zones)} zones, cannot tell which to use")
        return zones[0]["id"]

    def list_records(self, zone_id: str) -> List[dict]:
        """Every DNS record in the zone, following pagination to the end."""
        records: List[dict] = []
        page = 1
        while True:
            body = self._request(
                "GET", f"/zones/{zone_id}/dns_records", params={"page": page, "per_page": PAGE_SIZE}
            )
            result = body.get("result") or []
            records.extend(result)
            total_pages = (body.get("result_info") or {}).get("total_pages")
            # Without total_pages, a full page means there may be more.
            more = page < total_pages if total_pages is not None else len(result) == PAGE_SIZE
            if not result or not more:
                return records
            page += 1

    def batch(self, zone_id: str, groups: Sequence[ChangeGroup]) -> None:
        """Apply change groups; each request is atomic and never splits a group."""
        payload: dict = {"deletes": [], "posts": []}
        size = 0
        for deletes, posts in groups:
            count = len(deletes) + len(posts)
            if size and size + count > BATCH_LIMIT:
                self._request("POST", f"/zones/{zone_id}/dns_records/batch", json=payload)
                payload, size = {"deletes": [], "posts": []}, 0
            payload["deletes"].extend({"id": record_id} for record_id in deletes)
            payload["posts"].extend(posts)
            size += count
        if size:
            self._request("POST", f"/zones/{zone_id}/dns_records/batch", json=payload)
