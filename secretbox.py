"""Encryption of secrets (service account passwords, API credentials) stored in the database.

AES-256-GCM (package `cryptography`). The master key is NEVER in the database:
  1. WATCHPOST_MASTER_KEY_FILE (or the old ESC_MASTER_KEY_FILE): path to the key file, or
  2. /run/secrets/esc_master_key (Docker secret), or
  3. /secrets/master_key in the container image (created by docker-entrypoint.sh on first start), or
  4. <DATA_DIR>/master.key, created on first start (local development).
The key is 32 bytes written as base64. If the key is lost, passwords must be entered again.

Stored value format: "v1:" + base64(nonce(12) || ciphertext+tag).
The tenant ID is used as AAD, so an encrypted password cannot be moved to another tenant.
"""
import base64
import os

import esc_db
from wpenv import env

DOCKER_SECRET = "/run/secrets/esc_master_key"
CONTAINER_KEY = "/secrets/master_key"
LOCAL_KEY = os.path.join(esc_db.DATA_DIR, "master.key")

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:  # pragma: no cover
    AESGCM = None


class SecretError(Exception):
    pass


def _require():
    if AESGCM is None:
        raise SecretError("Python package 'cryptography' is missing. Run: python -m pip install -r requirements.txt")


def key_source():
    explicit = env("MASTER_KEY_FILE")
    if explicit:
        return explicit
    if os.path.exists(DOCKER_SECRET):
        return DOCKER_SECRET
    if os.path.exists(CONTAINER_KEY):
        return CONTAINER_KEY
    return LOCAL_KEY


def _load_key():
    path = key_source()
    if not os.path.exists(path):
        if path != LOCAL_KEY:
            raise SecretError(f"Master key not found: {path}")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(base64.b64encode(os.urandom(32)).decode())
    with open(path, encoding="ascii") as fh:
        key = base64.b64decode(fh.read().strip())
    if len(key) != 32:
        raise SecretError(f"Master key in {path} is not 32 bytes (base64).")
    return key


def encrypt(plaintext, aad):
    _require()
    nonce = os.urandom(12)
    ct = AESGCM(_load_key()).encrypt(nonce, plaintext.encode("utf-8"), aad.encode("utf-8"))
    return "v1:" + base64.b64encode(nonce + ct).decode()


def decrypt(token, aad):
    _require()
    if not token or not token.startswith("v1:"):
        raise SecretError("Unknown encrypted value format.")
    raw = base64.b64decode(token[3:])
    try:
        return AESGCM(_load_key()).decrypt(raw[:12], raw[12:], aad.encode("utf-8")).decode("utf-8")
    except Exception as e:  # InvalidTag
        raise SecretError("The password cannot be decrypted (different master key?). Enter it again.") from e
