"""inf512-v1 Python port (512-bit key material) over the `cryptography` package.

Thin port of ``third_party/inf512-v1/src/node.ts``. Reproduces the frozen envelope
``INF5|1|alg|kdf|flags|salt|nonce-or-tweak|ct|tag-or-mac`` and must keep matching
``third_party/inf512-v1/vectors/inf512-v1.json`` byte for byte.

inf512-v1 means 512-bit key material: 64-byte master key, AES-256-GCM,
AES-256-XTS (which consumes a 512-bit key as two 256-bit halves), HKDF-SHA-512,
HMAC-SHA-512. There is no "AES-512".
"""

from __future__ import annotations

import hmac as _hmac
import hashlib
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"INF5"
VERSION = 1
ALG_GCM = 1
ALG_XTS = 2
KDF_HKDF_SHA512 = 1
HEADER_LEN = 8
SALT_LEN = 32
GCM_NONCE_LEN = 12
GCM_TAG_LEN = 16
XTS_TWEAK_LEN = 16
XTS_MIN_LEN = 16
MAC_LEN = 64
MASTER_LEN = 64
FORMAT_ID = "inf512-v1"


class Inf5Error(Exception):
    """Raised when an envelope cannot be parsed, authenticated or opened."""


def header(alg: int) -> bytes:
    return MAGIC + bytes((VERSION, alg, KDF_HKDF_SHA512, 0))


def info_string(product: str, purpose: str, id_: str) -> str:
    """info = "inf512-v1|<product>|<purpose>|<id>" """
    for part in (product, purpose, id_):
        if "|" in part:
            raise ValueError("info components must not contain '|'")
    return f"{FORMAT_ID}|{product}|{purpose}|{id_}"


def parse_header(env: bytes) -> int:
    """Validate the 8-byte header, return the algorithm id."""
    if len(env) < HEADER_LEN:
        raise Inf5Error("short envelope")
    if env[:4] != MAGIC:
        raise Inf5Error("bad magic")
    if env[4] != VERSION:
        raise Inf5Error("unsupported version")
    if env[6] != KDF_HKDF_SHA512 or env[7] != 0:
        raise Inf5Error("unsupported kdf/flags")
    if env[5] not in (ALG_GCM, ALG_XTS):
        raise Inf5Error("unsupported alg")
    return env[5]


def hkdf_sha512(ikm: bytes, salt: bytes, info: str, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA512(), length=length, salt=salt,
                info=info.encode("utf-8")).derive(ikm)


def sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def hmac_sha512(key: bytes, data: bytes) -> bytes:
    return _hmac.new(key, data, hashlib.sha512).digest()


def ct_equal(a: bytes, b: bytes) -> bool:
    return len(a) == len(b) and _hmac.compare_digest(a, b)


def random_master() -> bytes:
    return os.urandom(MASTER_LEN)


def _check_master(master: bytes) -> None:
    if len(master) != MASTER_LEN:
        raise Inf5Error("master key must be 64 bytes")


def seal_gcm(master: bytes, info: str, plaintext: bytes,
             salt: bytes | None = None, nonce: bytes | None = None) -> bytes:
    """AES-256-GCM envelope: header | salt(32) | nonce(12) | ct | tag(16)."""
    _check_master(master)
    salt = salt if salt is not None else os.urandom(SALT_LEN)
    nonce = nonce if nonce is not None else os.urandom(GCM_NONCE_LEN)
    if len(salt) != SALT_LEN or len(nonce) != GCM_NONCE_LEN:
        raise Inf5Error("bad salt/nonce length")
    head = header(ALG_GCM)
    key = hkdf_sha512(master, salt, info, 32)
    ct_with_tag = AESGCM(key).encrypt(nonce, plaintext, head + info.encode("utf-8"))
    return head + salt + nonce + ct_with_tag


def open_gcm(master: bytes, info: str, env: bytes) -> bytes:
    _check_master(master)
    if parse_header(env) != ALG_GCM:
        raise Inf5Error("not a GCM envelope")
    min_len = HEADER_LEN + SALT_LEN + GCM_NONCE_LEN + GCM_TAG_LEN
    if len(env) < min_len:
        raise Inf5Error("short envelope")
    o = HEADER_LEN
    salt = env[o:o + SALT_LEN]
    o += SALT_LEN
    nonce = env[o:o + GCM_NONCE_LEN]
    o += GCM_NONCE_LEN
    ct = env[o:len(env) - GCM_TAG_LEN]
    tag = env[len(env) - GCM_TAG_LEN:]
    key = hkdf_sha512(master, salt, info, 32)
    try:
        return AESGCM(key).decrypt(
            nonce, ct + tag, env[:HEADER_LEN] + info.encode("utf-8"))
    except Exception as exc:
        raise Inf5Error("authentication failed") from exc


def assert_xts_halves_differ(key: bytes) -> None:
    if len(key) != 64:
        raise Inf5Error("XTS key must be 64 bytes")
    if ct_equal(key[:32], key[32:]):
        raise Inf5Error("XTS key halves are equal")


def tweak_from_sector(sector: int) -> bytes:
    """16-byte little-endian tweak from a sector/offset number (IEEE 1619)."""
    sector &= (1 << 128) - 1
    return sector.to_bytes(16, "little")


def xts_raw(key: bytes, tweak: bytes, data: bytes, encrypt: bool) -> bytes:
    assert_xts_halves_differ(key)
    if len(tweak) != XTS_TWEAK_LEN:
        raise Inf5Error("tweak must be 16 bytes")
    if len(data) < XTS_MIN_LEN:
        raise Inf5Error("XTS needs >= 16 bytes")
    cipher = Cipher(algorithms.AES(key), modes.XTS(tweak))
    if encrypt:
        ctx = cipher.encryptor()
    else:
        ctx = cipher.decryptor()
    return ctx.update(data) + ctx.finalize()


def seal_xts(master: bytes, info: str, plaintext: bytes, tweak: bytes,
             salt: bytes | None = None) -> bytes:
    """AES-256-XTS envelope with HMAC-SHA-512 over header|salt|tweak|ct|info."""
    _check_master(master)
    salt = salt if salt is not None else os.urandom(SALT_LEN)
    if len(salt) != SALT_LEN:
        raise Inf5Error("bad salt length")
    if len(plaintext) < XTS_MIN_LEN:
        raise Inf5Error("XTS needs >= 16 bytes")
    head = header(ALG_XTS)
    okm = hkdf_sha512(master, salt, info, 128)
    ct = xts_raw(okm[:64], tweak, plaintext, True)
    body = head + salt + tweak + ct
    mac = hmac_sha512(okm[64:], body + info.encode("utf-8"))
    return body + mac


def open_xts(master: bytes, info: str, env: bytes) -> bytes:
    _check_master(master)
    if parse_header(env) != ALG_XTS:
        raise Inf5Error("not an XTS envelope")
    min_len = HEADER_LEN + SALT_LEN + XTS_TWEAK_LEN + XTS_MIN_LEN + MAC_LEN
    if len(env) < min_len:
        raise Inf5Error("short envelope")
    salt = env[HEADER_LEN:HEADER_LEN + SALT_LEN]
    okm = hkdf_sha512(master, salt, info, 128)
    body = env[:len(env) - MAC_LEN]
    want = hmac_sha512(okm[64:], body + info.encode("utf-8"))
    if not ct_equal(want, env[len(env) - MAC_LEN:]):
        raise Inf5Error("authentication failed")
    t0 = HEADER_LEN + SALT_LEN
    return xts_raw(okm[:64], body[t0:t0 + 16], body[t0 + 16:], False)


def migrate_to_gcm(master: bytes, info: str, data: bytes) -> bytes:
    """Wrap legacy/plaintext data: returns env if already INF5, else seals it."""
    try:
        parse_header(data)
        is_inf5 = True
    except Inf5Error:
        is_inf5 = False
    return data if is_inf5 else seal_gcm(master, info, data)
