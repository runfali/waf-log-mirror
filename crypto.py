# -*- coding: utf-8 -*-
"""Small symmetric secret box for credentials stored in SQLite.

The console has no third-party crypto dependency.  A key is derived from
config.SECRET_KEY and a fixed context string; secrets are encrypted with an
HMAC-SHA256 counter-mode keystream and authenticated with a separate HMAC tag.
The format is versioned so the envelope can be replaced later.

This protects secrets at rest in the local SQLite file.  It is not a KMS and
it does not protect the process from a reader who can already read its memory.
"""
import base64
import hashlib
import hmac
import os

import config

_PREFIX = "v1:"
_CONTEXT = b"waf-log-mirror/secret/v1"
# v1 legacy context: retained only to decrypt rows written before the rename.
_LEGACY_CONTEXT = b"safeline-console/secret/v1"
_NONCE_LEN = 16
_TAG_LEN = 32


def _master_key(context: bytes = _CONTEXT) -> bytes:
    secret = (getattr(config, "SECRET_KEY", "") or "").encode("utf-8")
    if not secret:
        raise RuntimeError("SECRET_KEY is empty; cannot protect stored secrets")
    return hmac.new(secret, context, hashlib.sha256).digest()


def _subkey(label: bytes, context: bytes = _CONTEXT) -> bytes:
    return hmac.new(_master_key(context), label, hashlib.sha256).digest()


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hmac.new(key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest())
        counter += 1
    return bytes(out[:length])


def encrypt(plain: str) -> str:
    raw = (plain or "").encode("utf-8")
    nonce = os.urandom(_NONCE_LEN)
    stream = _keystream(_subkey(b"enc"), nonce, len(raw))
    cipher = bytes(a ^ b for a, b in zip(raw, stream))
    tag = hmac.new(_subkey(b"mac"), nonce + cipher, hashlib.sha256).digest()
    return _PREFIX + base64.urlsafe_b64encode(nonce + cipher + tag).decode("ascii")


def _decrypt_with_context(token: str, context: bytes) -> str:
    try:
        packed = base64.urlsafe_b64decode(token[len(_PREFIX):].encode("ascii"))
    except Exception as exc:
        raise ValueError("invalid secret envelope") from exc
    if len(packed) < _NONCE_LEN + _TAG_LEN:
        raise ValueError("truncated secret envelope")
    nonce, cipher, tag = packed[:_NONCE_LEN], packed[_NONCE_LEN:-_TAG_LEN], packed[-_TAG_LEN:]
    expected = hmac.new(_subkey(b"mac", context), nonce + cipher, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("secret envelope authentication failed")
    stream = _keystream(_subkey(b"enc", context), nonce, len(cipher))
    return bytes(a ^ b for a, b in zip(cipher, stream)).decode("utf-8")


def decrypt(token: str) -> str:
    if not token:
        return ""
    if not token.startswith(_PREFIX):
        raise ValueError("unsupported secret envelope")
    try:
        return _decrypt_with_context(token, _CONTEXT)
    except ValueError as exc:
        try:
            return _decrypt_with_context(token, _LEGACY_CONTEXT)
        except ValueError:
            raise exc
