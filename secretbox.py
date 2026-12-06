"""Šifriranje tajni (lozinke ESC servisnih korisnika) za spremanje u bazu.

AES-256-GCM (paket `cryptography`). Glavni ključ NIKAD nije u bazi:
  1. WATCHPOST_MASTER_KEY_FILE (ili stari ESC_MASTER_KEY_FILE) (putanja do datoteke s ključem), ili
  2. /run/secrets/esc_master_key (Docker secret), ili
  3. <DATA_DIR>/master.key, koji se stvara pri prvom pokretanju (lokalni razvoj).
Ključ je 32 bajta zapisana kao base64. Ako se ključ izgubi, lozinke se moraju ponovno upisati.

Format spremljene vrijednosti: "v1:" + base64(nonce(12) || ciphertext+tag).
Kao AAD se koristi ID klijenta, pa se šifrirana lozinka ne može prebaciti drugom klijentu.
"""
import base64
import os

import esc_db
from wpenv import env

DOCKER_SECRET = "/run/secrets/esc_master_key"
LOCAL_KEY = os.path.join(esc_db.DATA_DIR, "master.key")

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:  # pragma: no cover
    AESGCM = None


class SecretError(Exception):
    pass


def _require():
    if AESGCM is None:
        raise SecretError("Nedostaje Python paket 'cryptography'. Pokrenite: python -m pip install -r requirements.txt")


def key_source():
    explicit = env("MASTER_KEY_FILE")
    if explicit:
        return explicit
    if os.path.exists(DOCKER_SECRET):
        return DOCKER_SECRET
    return LOCAL_KEY


def _load_key():
    path = key_source()
    if not os.path.exists(path):
        if path != LOCAL_KEY:
            raise SecretError(f"Glavni ključ nije pronađen: {path}")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(base64.b64encode(os.urandom(32)).decode())
    with open(path, encoding="ascii") as fh:
        key = base64.b64decode(fh.read().strip())
    if len(key) != 32:
        raise SecretError(f"Glavni ključ u {path} nije 32 bajta (base64).")
    return key


def encrypt(plaintext, aad):
    _require()
    nonce = os.urandom(12)
    ct = AESGCM(_load_key()).encrypt(nonce, plaintext.encode("utf-8"), aad.encode("utf-8"))
    return "v1:" + base64.b64encode(nonce + ct).decode()


def decrypt(token, aad):
    _require()
    if not token or not token.startswith("v1:"):
        raise SecretError("Nepoznat format šifrirane vrijednosti.")
    raw = base64.b64decode(token[3:])
    try:
        return AESGCM(_load_key()).decrypt(raw[:12], raw[12:], aad.encode("utf-8")).decode("utf-8")
    except Exception as e:  # InvalidTag
        raise SecretError("Lozinku nije moguće dešifrirati (drugi glavni ključ?). Upišite je ponovno.") from e
