# netbox2dns

Sync IP addresses from NetBox to DNS: PTR records in PowerDNS, A/AAAA records in PowerDNS or Cloudflare.

For every IP address in the prefixes you configure, netbox2dns keeps:

- a **PTR** record in the matching PowerDNS reverse zone, including RFC 2317 classless zones
- an **A/AAAA** record in the matching forward zone, hosted in PowerDNS or Cloudflare

The name comes from the address's `dns_name` in NetBox. Addresses without a valid name get a generated one, such as `static-198-51-100-7.cust.example.net`, so every address has a PTR, and usually a matching A/AAAA. The exceptions are names outside your forward zones and names it has to leave alone (see below).

## Safety first

netbox2dns is built to run unattended, so it is careful about what it touches:

- **Only your prefixes.** PTRs are only created, changed or deleted for addresses inside the configured prefixes. Everything else in a zone is left alone.
- **Only its own forward records.** Every A/AAAA record it writes is tagged with the comment `managed by netbox2dns`. Untagged records are never changed or deleted. A name that holds a CNAME, or a hand-made, proxied or disabled record, is skipped with a warning. The zone apex (e.g. `example.net.` itself) is never managed.
- **Forward deletes stay inside your prefixes too.** A tagged A/AAAA record is only deleted if all its addresses are inside the configured prefixes. Removing a prefix from the config, or another deployment sharing the zone, never loses records to this run.
- **Limits on mass changes.** If one run would delete or overwrite more records than `max_deletes` / `max_replaces`, nothing at all is applied. Every change is worked out before any is made.
- **Empty NetBox results are refused.** If NetBox returns no addresses for a prefix, the run stops instead of deleting everything. Pass `--allow-empty` if that is expected.
- **Unclear data is left alone.** An IP with conflicting names in NetBox, or a name shared by several IPs, keeps its existing records and is logged.
- **One bad zone doesn't block the rest.** A zone that fails is logged, the other zones still sync, and the exit code is 1. The same goes for PTRs that can't be published because their reverse zone is missing or read-only. Problems that make the whole picture unreliable stop the run before anything is written: NetBox or the PowerDNS zone list can't be read, or a configured classless zone doesn't exist.
- **Read-only zones are never written.** Secondary (slave) zones in PowerDNS are skipped.
- **`--dry-run`** shows every planned change without making it.

## Which addresses are synced

Only NetBox IP addresses that:

- are inside one of the configured `prefixes`
- are in the global table (no VRF)
- have status `active`, `dhcp` or `slaac`

Existing records for addresses that leave this scope are removed on the next run, for example when an address is set to `reserved` or `deprecated`.

A `dns_name` must be a full domain name to be used. Single-label names like `host1`, names with underscores and names over 253 characters fall back to the generated name, with a warning on every run.

## Things to know

- **NetBox editors control DNS names.** Anyone who can set `dns_name` in NetBox can publish any name in your forward zones that doesn't exist yet, such as `www` or `autodiscover`. Existing hand-made records are protected, and the zone apex is refused, but give NetBox write access accordingly.
- **TTL-only fixes count as replaces.** Changing `ptr_ttl` or `forward_ttl` rewrites every record with the old TTL, which counts towards `max_replaces`. Raise the limit for that run with `--max-replaces`.
- **Nested reverse zones.** If both `51.198.in-addr.arpa.` and `100.51.198.in-addr.arpa.` exist, PTRs belong in the more specific zone, and copies left in the parent are deleted (and counted towards `max_deletes`).
- **PowerDNS comments.** The ownership tag on forward records in PowerDNS is an rrset comment, which needs a backend that stores comments, such as the generic SQL backends.
- **Secondaries.** PowerDNS only bumps the SOA serial on API changes if the zone has `SOA-EDIT-API` metadata set. Without it, secondaries won't pick up the changes.

## Requirements

- Python 3.9 or newer
- NetBox with an API token that can read IP addresses
- PowerDNS Authoritative with the HTTP API enabled
- Optional: a Cloudflare API token with Zone:Read and DNS:Edit on the zones you list

## Installation

```sh
git clone https://github.com/shrptech/netbox2dns.git
cd netbox2dns
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp config.example.yaml config.yaml
cp .env.example .env && chmod 600 .env
```

## Configuration

Settings live in `config.yaml`, next to the script by default. `config.example.yaml` documents every option:

```yaml
netbox_url: https://netbox.example.net
pdns_url: http://localhost:8081/api/v1

prefixes:
  - 198.51.100.0/24
  - 203.0.113.64/26
  - 2001:db8::/32

# RFC 2317 zones delegated to you, with the prefix each one covers.
classless_zones:
  - zone: 64-127.113.0.203.in-addr.arpa
    prefix: 203.0.113.64/26

# Where A/AAAA records go. Leave empty to manage PTRs only.
forward_zones:
  - name: example.com
    provider: cloudflare
  - name: example.net
    provider: powerdns

# Addresses with any of these NetBox tags get a PTR, but no A/AAAA for their dns_name.
forward_skip_tags:
  - no-dns

fallback_domain: cust.example.net
ptr_ttl: 900
forward_ttl: 900
max_deletes: 50
max_replaces: 50
```

`config.yaml` is in `.gitignore`. Secrets never go in it; they come from environment variables:

| Variable | Needed |
| --- | --- |
| `NETBOX_TOKEN` | always |
| `PDNS_API_KEY` | always |
| `CLOUDFLARE_API_TOKEN` | when a forward zone uses Cloudflare |

The simplest way to provide them is a `.env` file next to `main.py`, which is loaded automatically:

```sh
cp .env.example .env
chmod 600 .env
```

The file takes `KEY=value` lines (optionally `export KEY=value`, with or without quotes). Variables already set in the real environment win over the file. Use `--env-file PATH` to load a different file. `.env` is in `.gitignore`, and netbox2dns warns if other users can read it.

### Reverse zones

Reverse zones are found automatically in PowerDNS; each PTR goes into the most specific zone that contains it. Prefixes don't need to be octet- or nibble-aligned.

For RFC 2317 classless zones, list each zone with its prefix under `classless_zones`. The PTR for 203.0.113.70 is then written at `70.64-127.113.0.203.in-addr.arpa.`, and the /24 parent zone is never touched. The parent is usually hosted by your upstream provider.

### Forward zones

Each forward zone names its provider, `powerdns` or `cloudflare`. A name gets an A/AAAA record only if it falls inside one of the listed zones; the most specific zone wins. When `forward_zones` is set, `fallback_domain` must be inside one of them, so generated names resolve both ways.

Addresses carrying a tag listed in `forward_skip_tags` (matched against the tag's name or slug, case ignored) get no A/AAAA record for their `dns_name`; each one is logged as a warning, and they still get their PTR. Tagged addresses without a `dns_name` still get an A/AAAA record for their generated fallback name. A record the script made earlier for such an address is deleted.

Cloudflare records are always created DNS only (not proxied), so they return the real address and match the PTR.

## Usage

```sh
# See what would change
.venv/bin/python main.py --dry-run -v

# Apply
.venv/bin/python main.py
```

| Option | Effect |
| --- | --- |
| `-c`, `--config PATH` | Use another config file |
| `--env-file PATH` | Load secrets from another file instead of `.env` |
| `--dry-run` | Show changes without applying them |
| `--only ptr` / `--only forward` | Sync only PTR or only A/AAAA records |
| `--max-deletes N` | Override `max_deletes` for this run |
| `--max-replaces N` | Override `max_replaces` for this run |
| `--allow-empty` | Sync even if NetBox returns no addresses for a prefix |
| `-v`, `--verbose` | Debug logging |

Exit codes: `0` success, `1` something could not be read, written or published, or a safety limit stopped the run, `2` invalid config, a bad `.env` file or a missing secret.

### First run

1. Start with one test zone in `forward_zones`.
2. Run `--dry-run` and read the planned deletes carefully. The VRF and status filtering may remove records you expect to keep.
3. Apply, then add the remaining zones.

### Running on a schedule

Run it from cron or a systemd timer, for example every 10 minutes. The `.env` next to `main.py` is picked up automatically. `flock -n` skips a run if the previous one is still going:

```cron
*/10 * * * * flock -n /tmp/netbox2dns.lock /opt/netbox2dns/.venv/bin/python /opt/netbox2dns/main.py >> /var/log/netbox2dns.log 2>&1
```

With systemd you can also pass the file to the service with `EnvironmentFile=/opt/netbox2dns/.env`.

## Development

```sh
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest
```

The tests use fake NetBox, PowerDNS and Cloudflare clients and need no network access.

| Module | Purpose |
| --- | --- |
| `main.py` | Command line and the run: plan, check limits, apply |
| `envfile.py` | Loading secrets from `.env` |
| `config.py` | Loading and validating `config.yaml` |
| `netbox.py` | Fetching addresses and choosing each address's name |
| `ptr.py` | PTR records in reverse and classless zones |
| `forward.py` | A/AAAA records in PowerDNS and Cloudflare |
| `records.py` | Shared diffing and change plans |
| `names.py` | DNS name and address helpers |
| `pdns.py`, `cloudflare_client.py` | Minimal API clients |

## License

MIT. See [LICENSE](LICENSE).
