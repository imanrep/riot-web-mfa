import base64
import json
import re
import time
from urllib.parse import parse_qs, urlparse

import requests

from .totp import get_code

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/149 Safari/537.36"
SSO_COOKIE_NAMES = ("ssid", "clid", "csid", "tdid", "sub", "ccid", "asid")
REAUTH_BODY = {
    "client_id": "ritoplus", "nonce": "1", "redirect_uri": "http://localhost/redirect",
    "response_type": "token id_token",
    "scope": "openid account link ban lol summoner offline_access riot://riot.authenticator/session.auth",
}


def headers(csrf: str):
    return {
        "accept": "application/json", "content-type": "application/json", "csrf-token": csrf,
        "origin": "https://account.riotgames.com", "referer": "https://account.riotgames.com/",
        "user-agent": USER_AGENT,
    }


def fetch_csrf(cookies: dict) -> str:
    response = requests.get("https://account.riotgames.com/", cookies=cookies, headers={"user-agent": USER_AGENT}, timeout=20)
    response.raise_for_status()
    match = re.search(r"<meta name=['\"]csrf-token['\"] content=['\"]([^'\"]+)", response.text)
    if not match:
        raise RuntimeError("Riot CSRF token was not found")
    return match.group(1)


def fetch_user(cookies: dict, csrf: str):
    response = requests.get("https://account.riotgames.com/api/account/v1/user", cookies=cookies, headers=headers(csrf), timeout=20)
    response.raise_for_status()
    return response.json()


def riot_name(user: dict) -> str:
    alias = user.get("alias") or {}
    return f"{alias['game_name']}#{alias['tag_line']}" if alias.get("game_name") and alias.get("tag_line") else user.get("username") or "Unknown"


def fetch_mfa_factors(cookies: dict, csrf: str):
    response = requests.get("https://account.riotgames.com/api/mfa/v2/factors", cookies=cookies, headers=headers(csrf), timeout=20)
    response.raise_for_status()
    data = response.json()
    return data if isinstance(data, list) else data.get("factors", [])


def email_mfa_enabled(cookies: dict, csrf: str) -> bool:
    factors = fetch_mfa_factors(cookies, csrf)
    return any(x.get("factor") == "email" and x.get("status") == "enabled" for x in factors)


def mobile_mfa_enabled(cookies: dict, csrf: str) -> bool:
    factors = fetch_mfa_factors(cookies, csrf)
    return any(x.get("factor") == "riotmobile" and x.get("status") == "enabled" for x in factors)


def enable_mobile_mfa(cookies: dict, csrf: str) -> str:
    response = requests.post("https://account.riotgames.com/api/mfa/v2/factors/riotmobile/enable", cookies=cookies, headers=headers(csrf), timeout=20)
    response.raise_for_status()
    seed = response.json().get("secret")
    if not seed:
        raise RuntimeError("Riot Mobile MFA is already enabled. Disable Riot Mobile on the Riot account before adding it again.")
    return seed


def disable_mobile_mfa(cookies: dict, csrf: str):
    response = requests.delete(
        "https://account.riotgames.com/api/mfa/v2/factors/riotmobile",
        cookies=cookies,
        headers=headers(csrf),
        timeout=20,
    )
    response.raise_for_status()


def verify_mobile_mfa(access_token: str, seed: str):
    response = requests.post(
        "https://api.account.riotgames.com/mfa/v1/factor/riotmobile/verify",
        headers={"Authorization": f"Bearer {access_token}", "Content-Type": "application/json"},
        json={"device": "Riot 2FA Web Vault", "otp": get_code(seed)},
        timeout=20,
    )
    response.raise_for_status()


def mint_access_token(sso: dict) -> str | None:
    if not sso.get("ssid"):
        return None
    session = requests.Session()
    for name, value in sso.items():
        session.cookies.set(name, value, domain="auth.riotgames.com")
    response = session.post("https://auth.riotgames.com/api/v1/authorization", json=REAUTH_BODY, headers={"user-agent": USER_AGENT}, timeout=20, allow_redirects=False)
    response.raise_for_status()
    data = response.json()
    uri = (((data.get("response") or {}).get("parameters") or {}).get("uri")) or ""
    match = re.search(r"access_token=([^&]+)", uri)
    return match.group(1) if match else None


def fetch_identity(access_token: str):
    response = requests.get(
        "https://auth.riotgames.com/userinfo",
        headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
        timeout=20,
    )
    response.raise_for_status()
    return response.json()


def parse_qr(text: str):
    text = text.strip()
    if text.startswith("http"):
        query = parse_qs(urlparse(text).query)
        return (query.get("suuid") or [None])[0], (query.get("cluster") or [None])[0]
    if ":" in text:
        return tuple(piece.strip() for piece in text.split(":", 1))
    return None, None


def auth_headers(token: str):
    return {
        "Authorization": f"Bearer {token}", "Content-Type": "application/json", "Accept": "application/json",
        "User-Agent": "RiotGamesApi/26.3.0.0 rso-authenticator (Android;12.31;) ritoplus/5.3.0",
    }


def qr_info(token: str, suuid: str, cluster: str):
    response = requests.get(f"https://authenticate.riotgames.com/api/v1/session/info?suuid={suuid}&cluster={cluster}", headers=auth_headers(token), timeout=20)
    response.raise_for_status()
    return response.json()


def qr_location(info: dict) -> str:
    request_geo = ((info.get("request") or {}).get("geolocation") or {})
    session_geo = ((info.get("auth_session") or {}).get("geolocation") or {})
    geo = request_geo or session_geo
    lat, lon = geo.get("lat"), geo.get("lon")
    if not lat or not lon:
        return "Unknown location"
    try:
        response = requests.get(
            "https://nominatim.openstreetmap.org/reverse",
            params={"lat": lat, "lon": lon, "format": "json", "zoom": 10},
            headers={"User-Agent": "Riot2FA-WebVault/1.0"},
            timeout=8,
        )
        response.raise_for_status()
        address = response.json().get("address") or {}
        city = (
            address.get("city") or address.get("town") or address.get("village")
            or address.get("county") or address.get("state")
        )
        country = address.get("country")
        return ", ".join(value for value in (city, country) if value) or "Unknown location"
    except Exception:
        return "Unknown location"


def qr_approve(token: str, suuid: str, cluster: str):
    response = requests.post("https://authenticate.riotgames.com/api/v1/session/authentication", headers=auth_headers(token), json={"suuid": suuid, "cluster": cluster, "remember": True}, timeout=20)
    response.raise_for_status()
    return response.json() if response.content else {}


def decode_jwt(token: str):
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
