"""NVD API key storage. The key never lives in a file in the project or in logs.

Lookup order:
  1. NVD_API_KEY_FILE environment variable -> path to a file holding the key
     (Docker secrets on the future home server)
  2. NVD_API_KEY environment variable
  3. The OS credential store via keyring (Windows Credential Manager on the laptop)

Set it on the laptop with:  python -m cti_aggregator set-nvd-key   (prompted, not echoed)
"""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path

SERVICE = "cti-aggregator"
USERNAME = "nvd-api-key"
# NVD keys are UUIDs; accept a slightly wider safe charset in case the format changes.
_KEY_RE = re.compile(r"^[A-Za-z0-9-]{20,64}$")

log = logging.getLogger(__name__)


def valid_key(value: str) -> bool:
    return bool(_KEY_RE.fullmatch(value or ""))


def get_nvd_key() -> str | None:
    path = os.environ.get("NVD_API_KEY_FILE")
    if path:
        try:
            value = Path(path).read_text(encoding="utf-8").strip()
        except OSError as exc:
            log.warning("NVD_API_KEY_FILE is set but unreadable (%s)", type(exc).__name__)
            value = ""
        return value if valid_key(value) else None
    value = os.environ.get("NVD_API_KEY", "").strip()
    if value:
        return value if valid_key(value) else None
    try:
        import keyring
        value = keyring.get_password(SERVICE, USERNAME)
    except Exception as exc:  # no usable credential backend on this machine
        log.debug("Credential store unavailable: %s", type(exc).__name__)
        return None
    return value if value and valid_key(value) else None


def set_nvd_key(value: str) -> None:
    if not valid_key(value):
        raise ValueError("That doesn't look like an NVD API key (expected a UUID-style value).")
    import keyring
    keyring.set_password(SERVICE, USERNAME, value)


def clear_nvd_key() -> bool:
    import keyring
    from keyring.errors import PasswordDeleteError
    try:
        keyring.delete_password(SERVICE, USERNAME)
        return True
    except PasswordDeleteError:
        return False


def redact(text: str, secret: str | None) -> str:
    """Remove the key from any text before it is logged or stored."""
    return text.replace(secret, "***") if secret else text
