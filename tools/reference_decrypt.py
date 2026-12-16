#!/usr/bin/env python3
"""
Independent reference decryptor for CipherVault messages (formats v1 and v2).

It shares no code with the web app, so it can verify the specification in
docs/SECURITY.md and recover messages even if the website is unavailable.

    pip install argon2-cffi cryptography pynacl
    python reference_decrypt.py            # prompts for message and passphrase

The passphrase is read with getpass (not echoed, not stored).
"""
import base64
import getpass
import hmac
import re
import struct
import sys
import unicodedata

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_decrypt

PRESETS = {  # name: (memory KiB, iterations, parallelism)
    "standard": (65536, 3, 4),
    "compatible": (19456, 2, 1),
    "strong": (262144, 4, 4),
}
ALGORITHMS = ["aes-256-gcm", "xchacha20-poly1305", "chacha20-poly1305", "aes-256-gcm-siv", "cascade"]


class Failed(Exception):
    pass


def b64decode(text: str) -> bytes:
    text = re.sub(r"\s+", "", text)
    text = re.sub(r"^CipherVault:v1:", "", text)
    if not re.fullmatch(r"[A-Za-z0-9+/]*", text) or len(text) % 4 == 1:
        raise Failed("not Base64")
    return base64.b64decode(text + "=" * (-len(text) % 4))


def argon2(passphrase: bytes, salt: bytes, preset) -> bytes:
    m, t, p = preset
    return hash_secret_raw(passphrase, salt, time_cost=t, memory_cost=m, parallelism=p, hash_len=32, type=Type.ID)


def hkdf(ikm: bytes, salt: bytes, info: str, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info.encode()).derive(ikm)


def open_v2(alg: str, keys, nonce: bytes, body: bytes, aad: bytes) -> bytes:
    if alg == "aes-256-gcm":
        return AESGCM(keys[0]).decrypt(nonce[:12], body, aad)
    if alg == "aes-256-gcm-siv":
        return AESGCMSIV(keys[0]).decrypt(nonce[:12], body, aad)
    if alg == "chacha20-poly1305":
        return ChaCha20Poly1305(keys[0]).decrypt(nonce[:12], body, aad)
    if alg == "xchacha20-poly1305":
        return crypto_aead_xchacha20poly1305_ietf_decrypt(body, aad, nonce, keys[0])
    if alg == "cascade":
        inner = AESGCM(keys[0]).decrypt(nonce[:12], body, aad)
        return crypto_aead_xchacha20poly1305_ietf_decrypt(inner, aad, nonce, keys[1])
    raise Failed("unknown algorithm")


def decrypt_v2(raw: bytes, passphrase: bytes):
    if len(raw) < 73:
        raise Failed("too short")
    salt, nonce, commit, aad, body = raw[:16], raw[16:40], raw[40:56], raw[:56], raw[56:]
    for preset_name, preset in PRESETS.items():
        ikm = argon2(passphrase, salt, preset)
        for alg in ALGORITHMS:
            base = f"CipherVault/v2/{alg}/{preset_name}/"
            if not hmac.compare_digest(hkdf(ikm, salt, base + "commit", 16), commit):
                continue
            n_keys = 2 if alg == "cascade" else 1
            keys = [hkdf(ikm, salt, f"{base}key{i + 1}", 32) for i in range(n_keys)]
            try:
                inner = open_v2(alg, keys, nonce, body, aad)
            except Exception:
                raise Failed("passphrase correct, but the message was modified")
            text = inner.rstrip(b"\x00")
            if not text.endswith(b"\x80"):
                raise Failed("bad padding")
            return text[:-1].decode("utf-8"), alg, preset_name
    raise Failed("wrong passphrase or not a CipherVault message")


def decrypt_v1(raw: bytes, passphrase: bytes):
    if len(raw) < 53 or raw[0:3] != b"\x01\x01\x01":
        raise Failed("not v1")
    (m,) = struct.unpack(">I", raw[3:7])
    key = argon2(passphrase, raw[9:25], (m, raw[7], raw[8]))
    try:
        return AESGCM(key).decrypt(raw[25:37], raw[37:], raw[:37]).decode("utf-8"), "aes-256-gcm", "v1"
    except Exception:
        raise Failed("v1 authentication failed")


def decrypt(message: str, passphrase: str):
    raw = b64decode(message)
    pw = unicodedata.normalize("NFC", passphrase).encode("utf-8")
    try:
        return decrypt_v1(raw, pw)
    except Failed:
        if message.strip().startswith("CipherVault:v1:"):
            raise
    return decrypt_v2(raw, pw)


if __name__ == "__main__":
    msg = input("Encrypted message: ")
    pw = getpass.getpass("Passphrase: ")
    try:
        text, alg, preset = decrypt(msg, pw)
    except Failed as e:
        sys.exit(f"Failed: {e}")
    print(f"[{alg}, {preset}]")
    print(text)
