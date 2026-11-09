import base64
import hashlib
import hmac
import time
from urllib.parse import parse_qs, urlparse

PERIOD = 30


def extract_seed(value: str) -> str:
    value = value.strip()
    if value.startswith(("http://", "https://", "otpauth://")):
        query = parse_qs(urlparse(value).query)
        value = (query.get("seed") or query.get("secret") or [""])[0]
    seed = value.replace(" ", "").replace("-", "").upper().rstrip("=")
    if not seed:
        raise ValueError("A TOTP seed is required")
    try:
        base64.b32decode(seed + "=" * (-len(seed) % 8), casefold=True)
    except Exception as exc:
        raise ValueError("The TOTP seed is not valid base32") from exc
    return seed


def get_code(seed: str, now: int | None = None) -> str:
    timestamp = int(time.time()) if now is None else now
    key = base64.b32decode(seed + "=" * (-len(seed) % 8), casefold=True)
    counter = (timestamp // PERIOD).to_bytes(8, "big")
    digest = hmac.new(key, counter, hashlib.sha256).digest()
    offset = digest[-1] & 0x0F
    number = int.from_bytes(digest[offset : offset + 4], "big") & 0x7FFFFFFF
    return str(number % 1_000_000).zfill(6)
