"""inf512-v1 at-rest encryption for persisted ARGUS artifacts.

Covers what this pipeline writes to disk:
- ``edge_store/picture_*.json`` and ``edge_store/provenance_*.json`` (records, GCM)
- the pipeline picture dump ``argus_picture.json`` (record, GCM)
- ``argus_settings.json`` (config value, GCM)

Master key comes from the environment/config: ``INF512_MASTER_KEY``, 64 bytes as
hex or base64, one per user/org/device. Without a configured master key nothing
changes: files stay plaintext and one warning is logged per process.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import os
import warnings
from pathlib import Path

from argus.crypto_inf512 import (
    FORMAT_ID,
    Inf5Error,
    info_string,
    migrate_to_gcm,
    open_gcm,
    parse_header,
    seal_gcm,
)

logger = logging.getLogger("argus.inf512")

ENV_VAR = "INF512_MASTER_KEY"
_PRODUCT = "argus-odin"

_warned = False


class KeyMaterialError(ValueError):
    """INF512_MASTER_KEY is set but not usable."""


def _warn_once(message: str) -> None:
    global _warned
    if not _warned:
        _warned = True
        warnings.warn(message, stacklevel=3)
        logger.warning(message)


def load_master_key(environ=None):
    """Return 64 master-key bytes from INF512_MASTER_KEY, or None.

    Accepts 64-byte hex (128 hex chars) or base64 of 64 raw bytes.
    A set-but-invalid variable raises KeyMaterialError so operators see it
    immediately instead of silently running in plaintext.
    """
    environ = os.environ if environ is None else environ
    raw = environ.get(ENV_VAR)
    if raw is None:
        return None
    raw = raw.strip()
    if not raw:
        return None
    try:
        if len(raw) == 128:
            key = binascii.unhexlify(raw)
        else:
            padded = raw + "=" * (-len(raw) % 4)
            key = base64.urlsafe_b64decode(padded)
    except (binascii.Error, ValueError) as exc:
        raise KeyMaterialError(
            f"{ENV_VAR} is set but not valid hex/base64 key material: {exc}") from exc
    if len(key) != 64:
        raise KeyMaterialError(
            f"{ENV_VAR} must decode to exactly 64 bytes (got {len(key)})")
    return key


def _info(purpose: str, record_id: str) -> str:
    return info_string(_PRODUCT, purpose, record_id)


def is_envelope(data: bytes) -> bool:
    """True when data already carries an INF5 header."""
    if len(data) < 8:
        return False
    try:
        parse_header(data)
        return True
    except Inf5Error:
        return False


def seal_record(master, purpose: str, record_id: str, data: bytes) -> bytes:
    """Seal a record with GCM; the record id is bound into the info string."""
    return seal_gcm(master, _info(purpose, record_id), data)


def open_record(master, purpose: str, record_id: str, env: bytes) -> bytes:
    return open_gcm(master, _info(purpose, record_id), env)


def migrate_record(master, purpose: str, record_id: str, data: bytes) -> bytes:
    """Migrate legacy plaintext on read/write; INF5 data passes through untouched."""
    return migrate_to_gcm(master, _info(purpose, record_id), data)


def write_json(path, payload, *, master=None, purpose="records", record_id=None):
    """Serialize *payload* to JSON and write it, encrypted when a master key exists.

    Without a master key the file is written as plaintext JSON, unchanged behavior.
    """
    text = json.dumps(payload, indent=2)
    path = Path(path)
    if record_id is None:
        record_id = path.name
    if master is None:
        path.write_text(text + "\n", encoding="utf-8")
        return path
    envelope = seal_record(master, purpose, record_id, text.encode("utf-8"))
    path.write_bytes(envelope)
    return path


def read_json(path, *, master=None, purpose="records", record_id=None):
    """Read a file written by :func:`write_json`.

    With a master key: INF5 envelopes are opened, legacy plaintext is migrated
    on read (rewritten in place). Without one: only plaintext can be read;
    an encrypted file raises ``Inf5Error`` rather than leaking garbage.
    """
    path = Path(path)
    if record_id is None:
        record_id = path.name
    raw = path.read_bytes()
    if master is None:
        return json.loads(raw.decode("utf-8"))
    if is_envelope(raw):
        plain = open_record(master, purpose, record_id, raw)
    else:
        # Legacy plaintext: migrate on read, then rewrite in place.
        plain = migrate_record(master, purpose, record_id, raw)
        path.write_bytes(seal_record(master, purpose, record_id, plain))
    return json.loads(plain.decode("utf-8"))


def format_id() -> str:
    return FORMAT_ID
