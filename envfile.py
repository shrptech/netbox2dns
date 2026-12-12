"""Load environment variables from a .env file, without extra dependencies.

Supported syntax, one variable per line:
    KEY=value
    export KEY=value
    KEY="value with spaces"   or   KEY='value'
    # comments and blank lines are ignored

Values are taken literally: no variable expansion and no escape sequences.
Variables already set in the real environment always win over the file.
"""

from __future__ import annotations

import logging
import os
import re
import stat
from pathlib import Path
from typing import Dict, MutableMapping, Optional

log = logging.getLogger("netbox2dns")

_LINE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")


class EnvFileError(Exception):
    pass


def parse_env_file(path: Path) -> Dict[str, str]:
    try:
        text = path.read_text()
    except OSError as exc:
        raise EnvFileError(f"cannot read {path}: {exc}") from exc

    values: Dict[str, str] = {}
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = _LINE.match(line)
        if not match:
            raise EnvFileError(f"{path}:{number}: expected KEY=value")
        key, value = match.groups()
        if value[:1] in ("'", '"'):
            end = value.find(value[0], 1)
            if end == -1:
                raise EnvFileError(f"{path}:{number}: unterminated quote")
            rest = value[end + 1 :].strip()
            if rest and not rest.startswith("#"):
                raise EnvFileError(f"{path}:{number}: unexpected text after the closing quote")
            value = value[1:end]
        elif " #" in value:
            value = value.split(" #", 1)[0].rstrip()  # trailing comment on an unquoted value
        values[key] = value
    return values


def load_env_file(path: Path, environ: Optional[MutableMapping[str, str]] = None) -> int:
    """Set variables from `path` that aren't already set; returns how many were set."""
    environ = os.environ if environ is None else environ
    values = parse_env_file(path)
    try:
        if path.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            log.warning("%s is readable by other users; consider chmod 600", path)
    except OSError:
        pass
    added = 0
    for key, value in values.items():
        if key not in environ:
            environ[key] = value
            added += 1
    return added
