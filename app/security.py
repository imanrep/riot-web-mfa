import base64
import hashlib
import json
import os
import secrets
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

DATA_DIR = Path(os.getenv("DATA_DIR", "data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
_ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)


def _master_key() -> bytes:
    configured = os.getenv("MASTER_KEY", "").strip()
    if configured:
        key = base64.urlsafe_b64decode(configured + "=" * (-len(configured) % 4))
    else:
        path = DATA_DIR / "master.key"
        if not path.exists():
            path.write_bytes(secrets.token_bytes(32))
        key = path.read_bytes()
    if len(key) != 32:
        raise RuntimeError("MASTER_KEY must decode to exactly 32 bytes")
    return key


_aes = AESGCM(_master_key())


def password_hash(password: str) -> str:
    if len(password) < 3:
        raise ValueError("Password must be at least 3 characters")
    return _ph.hash(password)


def password_matches(encoded: str, password: str) -> bool:
    try:
        return _ph.verify(encoded, password)
    except VerifyMismatchError:
        return False


def encrypt_json(value: dict, context: str) -> tuple[bytes, bytes]:
    nonce = secrets.token_bytes(12)
    ciphertext = _aes.encrypt(nonce, json.dumps(value).encode(), context.encode())
    return nonce, ciphertext


def decrypt_json(nonce: bytes, ciphertext: bytes, context: str) -> dict:
    return json.loads(_aes.decrypt(nonce, ciphertext, context.encode()))


def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()
