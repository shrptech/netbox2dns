"""Sync DNS records from the IP addresses in NetBox.

For every address in the managed prefixes it maintains:
  * a PTR record in the matching PowerDNS reverse zone (or RFC 2317 classless zone)
  * an A/AAAA record in the matching forward zone, in PowerDNS or Cloudflare

Only addresses in NetBox's global table (no VRF) with status active, dhcp or
slaac get records. Settings come from a YAML config file; see
config.example.yaml.

Secrets come from the environment, or from a .env file next to the script
(variables already set in the environment win):
    NETBOX_TOKEN          (required)
    PDNS_API_KEY          (required)
    CLOUDFLARE_API_TOKEN  (required when a forward zone uses Cloudflare)
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from collections import Counter
from dataclasses import dataclass
from itertools import chain
from pathlib import Path
from typing import List, Optional
from urllib.parse import urlparse

import pynetbox
import requests

from cloudflare_client import Cloudflare, CloudflareError
from config import Config, ConfigError
from envfile import EnvFileError, load_env_file
from forward import plan_forward
from netbox import fetch_addresses, resolve_names, skip_tagged
from pdns import PowerDNS, PowerDNSError
from ptr import missing_classless_zones, plan_ptr
from records import ZonePlan

log = logging.getLogger("netbox2dns")

DEFAULT_CONFIG = Path(__file__).resolve().parent / "config.yaml"
DEFAULT_ENV_FILE = Path(__file__).resolve().parent / ".env"
HTTP_TIMEOUT = 30
API_ERRORS = (PowerDNSError, CloudflareError, requests.RequestException, pynetbox.RequestError)
# While reading, a NetBox maintenance page (ContentError) or an unparsable
# address (ValueError) must also end the run cleanly; nothing has been written.
READ_ERRORS = API_ERRORS + (pynetbox.ContentError, ValueError)
LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


@dataclass
class Options:
    dry_run: bool = False
    only: Optional[str] = None  # None, "ptr" or "forward"
    max_deletes: Optional[int] = None
    max_replaces: Optional[int] = None
    allow_empty: bool = False


def run(cfg: Config, nb: pynetbox.api, pdns: PowerDNS, opts: Options, cf: Optional[Cloudflare] = None) -> int:
    do_ptr = opts.only in (None, "ptr")
    do_forward = opts.only in (None, "forward") and bool(cfg.forward_zones)
    if opts.only == "forward" and not cfg.forward_zones:
        log.warning("--only forward given, but no forward_zones are configured; nothing to do")
    max_deletes = cfg.max_deletes if opts.max_deletes is None else opts.max_deletes
    max_replaces = cfg.max_replaces if opts.max_replaces is None else opts.max_replaces

    try:
        pdns_zones = {z["name"].lower(): z for z in pdns.list_zones()}
        addresses = fetch_addresses(cfg, nb)
    except READ_ERRORS as exc:
        log.error("could not read from NetBox or PowerDNS: %s", exc)
        return 1

    if do_ptr:
        missing = missing_classless_zones(cfg, pdns_zones)
        if missing:
            log.error("classless zones not found in PowerDNS: %s", ", ".join(missing))
            return 1

    empty = [str(p) for p, found in addresses.items() if not found]
    if empty and not opts.allow_empty:
        log.error(
            "NetBox returned no addresses for %s; refusing to sync (use --allow-empty if that is expected)",
            ", ".join(empty),
        )
        return 1

    all_addresses = list(chain.from_iterable(addresses.values()))
    resolved, held_ips = resolve_names(cfg, all_addresses)

    plans: List[ZonePlan] = []
    failed = False
    if do_ptr:
        ptr_plans, ptr_failed = plan_ptr(cfg, pdns, pdns_zones, resolved, held_ips, API_ERRORS)
        plans += ptr_plans
        failed |= ptr_failed
    if do_forward:
        fwd_resolved = skip_tagged(cfg, all_addresses, resolved)
        fwd_plans, fwd_failed = plan_forward(cfg, pdns, pdns_zones, cf, fwd_resolved, held_ips, API_ERRORS)
        plans += fwd_plans
        failed |= fwd_failed

    for plan in plans:
        for change in plan.changes:
            log.info("%s: %s", plan.zone, change.describe())
    counts = Counter(c.action for plan in plans for c in plan.changes)
    log.info(
        "planned: %d create, %d replace, %d delete in %d zones",
        counts["create"], counts["replace"], counts["delete"], len(plans),
    )

    over = []
    if counts["delete"] > max_deletes:
        over.append(f"{counts['delete']} deletes (limit {max_deletes})")
    if counts["replace"] > max_replaces:
        over.append(f"{counts['replace']} replaces (limit {max_replaces})")
    if over:
        log.error(
            "refusing to apply anything: %s. Check NetBox; if the changes are intended, "
            "rerun with a higher --max-deletes/--max-replaces.",
            " and ".join(over),
        )
        return 1

    if opts.dry_run:
        log.info("dry run, nothing applied")
        return 1 if failed else 0

    for plan in plans:
        try:
            plan.apply()
        except API_ERRORS as exc:
            log.error("%s: could not apply %d changes: %s", plan.zone, len(plan.changes), exc)
            failed = True
        else:
            log.info("%s: applied %d changes", plan.zone, len(plan.changes))
    return 1 if failed else 0


# --------------------------------------------------------------------------- CLI


class TimeoutSession(requests.Session):
    """requests.Session with a default timeout, since pynetbox sets none."""

    def request(self, *args, **kwargs):  # type: ignore[override]
        kwargs.setdefault("timeout", HTTP_TIMEOUT)
        return super().request(*args, **kwargs)


def require_env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise ConfigError(f"missing required environment variable {name}")
    return value


def warn_plain_http(cfg: Config) -> None:
    for key, url in (("netbox_url", cfg.netbox_url), ("pdns_url", cfg.pdns_url)):
        parsed = urlparse(url)
        if parsed.scheme == "http" and parsed.hostname not in LOOPBACK_HOSTS:
            log.warning("%s uses plain http to %s; the API token is sent unencrypted", key, parsed.hostname)


def non_negative_int(text: str) -> int:
    value = int(text)
    if value < 0:
        raise argparse.ArgumentTypeError("must be 0 or more")
    return value


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "-c", "--config", type=Path, default=DEFAULT_CONFIG, help="YAML config file (default: %(default)s)"
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        help=f"file with secrets as KEY=value lines (default: {DEFAULT_ENV_FILE}, if it exists)",
    )
    parser.add_argument("--dry-run", action="store_true", help="show changes without applying them")
    parser.add_argument("--only", choices=("ptr", "forward"), help="sync only PTR or only A/AAAA records")
    parser.add_argument("--max-deletes", type=non_negative_int, help="max deletions in one run (overrides the config)")
    parser.add_argument("--max-replaces", type=non_negative_int, help="max overwrites in one run (overrides the config)")
    parser.add_argument(
        "--allow-empty", action="store_true", help="sync even if NetBox returns no addresses for a prefix"
    )
    parser.add_argument("-v", "--verbose", action="store_true")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    try:
        cfg = Config.load(args.config)
    except ConfigError as exc:
        log.error("config: %s", exc)
        return 2

    env_file = args.env_file or DEFAULT_ENV_FILE
    if args.env_file or env_file.exists():
        try:
            added = load_env_file(env_file)
        except EnvFileError as exc:
            log.error("env file: %s", exc)
            return 2
        log.debug("loaded %d variables from %s", added, env_file)

    warn_plain_http(cfg)
    try:
        nb = pynetbox.api(cfg.netbox_url, token=require_env("NETBOX_TOKEN"))
        pdns = PowerDNS(cfg.pdns_url, require_env("PDNS_API_KEY"), timeout=HTTP_TIMEOUT)
        cf = None
        if args.only != "ptr" and cfg.uses_provider("cloudflare"):
            cf = Cloudflare(require_env("CLOUDFLARE_API_TOKEN"), timeout=HTTP_TIMEOUT)
    except ConfigError as exc:
        log.error("%s", exc)
        return 2
    nb.http_session = TimeoutSession()
    opts = Options(
        dry_run=args.dry_run,
        only=args.only,
        max_deletes=args.max_deletes,
        max_replaces=args.max_replaces,
        allow_empty=args.allow_empty,
    )
    return run(cfg, nb, pdns, opts, cf)


if __name__ == "__main__":
    sys.exit(main())
