import hashlib
import os
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import db, riot
from .security import new_token, password_hash, password_matches
from .totp import PERIOD, extract_seed, get_code


@asynccontextmanager
async def lifespan(_app):
    db.init()
    yield


app = FastAPI(title="Riot 2FA Web Vault", lifespan=lifespan, docs_url=None, redoc_url=None)
app.mount("/static", StaticFiles(directory="static"), name="static")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Permissions-Policy"] += ", display-capture=(self)"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' blob: data:; connect-src 'self'; frame-ancestors 'none'"
    )
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    if os.getenv("COOKIE_SECURE") == "1":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


_attempts: dict[str, list[float]] = {}
_attempt_lock = threading.Lock()


def check_attempts(key: str):
    """Allow five failed attempts per key in a rolling 15-minute window."""
    now = time.time()
    with _attempt_lock:
        recent = [stamp for stamp in _attempts.get(key, []) if stamp > now - 900]
        _attempts[key] = recent
        if len(recent) >= 5:
            raise HTTPException(429, "Too many attempts. Try again later.")


def failed_attempt(key: str):
    with _attempt_lock:
        _attempts.setdefault(key, []).append(time.time())


def clear_attempts(key: str):
    with _attempt_lock:
        _attempts.pop(key, None)


class LoginBody(BaseModel):
    password: str


class QRBody(BaseModel):
    value: str


class ExtensionAuthBody(BaseModel):
    sso: dict
    account_cookies: dict | None = None
    account_csrf: str | None = None


class ExtensionAddBody(BaseModel):
    name: str
    puuid: str
    seed: str
    password: str
    sso: dict
    account_cookies: dict
    account_csrf: str


class ExtensionRemoveBody(BaseModel):
    sso: dict
    account_cookies: dict
    account_csrf: str


def bearer(authorization: str = Header(default="")):
    return authorization[7:] if authorization.startswith("Bearer ") else ""


def unlocked(account_id: int, token: str = Depends(bearer)):
    session = db.session(token, "account")
    if not session or session["account_id"] != account_id:
        raise HTTPException(401, "Account is locked")
    return db.account_private(account_id)


@app.get("/", include_in_schema=False)
def home():
    return FileResponse("static/index.html")


@app.get("/api/accounts")
def accounts():
    return db.list_accounts()


@app.get("/api/source")
def source_info():
    archive = Path("static/roti-vault-extension.zip")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest() if archive.exists() else None
    return {
        "repository": "https://github.com/imanrep/riot-web-mfa",
        "extension_sha256": digest,
    }


@app.post("/api/accounts/{account_id}/unlock")
def unlock(account_id: int, body: LoginBody, request: Request):
    key = f"account:{account_id}:{request.client.host if request.client else 'unknown'}"
    check_attempts(key)
    row = db.account_row(account_id)
    if not row or not password_matches(row["password_hash"], body.password):
        failed_attempt(key)
        time.sleep(0.4)
        raise HTTPException(401, "Incorrect password")
    clear_attempts(key)
    private = db.account_private(account_id)
    cookies = private.get("account_cookies") or {}
    csrf = private.get("account_csrf")
    if cookies and csrf:
        try:
            try:
                csrf = riot.fetch_csrf(cookies)
                private["account_csrf"] = csrf
                db.update_account_private(account_id, private)
            except Exception:
                pass
            if not riot.mobile_mfa_enabled(cookies, csrf):
                db.delete_account(account_id)
                raise HTTPException(
                    410,
                    "Riot Mobile MFA was disabled, so this stale vault account was removed",
                )
        except HTTPException:
            raise
        except Exception:
            # Do not delete a valid seed merely because account cookies expired.
            pass
    token = new_token()
    db.save_session(token, "account", 15 * 60, account_id)
    return {"token": token, "expires_in": 900}


@app.get("/api/accounts/{account_id}/code")
def code(account_id: int, private=Depends(unlocked)):
    now = int(time.time())
    return {
        "code": get_code(private["seed"], now),
        "remaining": PERIOD - now % PERIOD,
        "capabilities": {"qr": bool((private.get("sso") or {}).get("ssid"))},
    }


def access_token(private: dict):
    token = riot.mint_access_token(private.get("sso") or {})
    if not token:
        raise HTTPException(409, "Saved Riot session expired; re-add this account")
    return token


@app.post("/api/accounts/{account_id}/qr/info")
def get_qr_info(account_id: int, body: QRBody, private=Depends(unlocked)):
    suuid, cluster = riot.parse_qr(body.value)
    if not suuid or not cluster:
        raise HTTPException(400, "This is not a Riot Client login QR code")
    info = riot.qr_info(access_token(private), suuid, cluster)
    return {"location": riot.qr_location(info)}


@app.post("/api/accounts/{account_id}/qr/approve")
def approve_qr(account_id: int, body: QRBody, private=Depends(unlocked)):
    suuid, cluster = riot.parse_qr(body.value)
    if not suuid or not cluster:
        raise HTTPException(400, "This is not a Riot Client login QR code")
    riot.qr_approve(access_token(private), suuid, cluster)
    return {"ok": True}


@app.delete("/api/accounts/{account_id}")
def remove_account(account_id: int, local_only: bool = False, private=Depends(unlocked)):
    if not local_only:
        cookies = private.get("account_cookies") or {}
        csrf = private.get("account_csrf")
        if not cookies or not csrf:
            raise HTTPException(
                409,
                "This older vault entry has no Riot account session for disabling MFA. Disable Riot Mobile on account.riotgames.com first, then choose local deletion.",
            )
        try:
            try:
                csrf = riot.fetch_csrf(cookies)
            except Exception:
                pass
            riot.disable_mobile_mfa(cookies, csrf)
        except Exception as exc:
            raise HTTPException(
                409,
                "Riot Mobile could not be disabled because the saved Riot account session expired. Disable it on account.riotgames.com first, then choose local deletion.",
            ) from exc
    db.delete_account(account_id)
    return {"ok": True, "riot_mobile_disabled": not local_only}


def extension_identity(sso: dict):
    try:
        token = riot.mint_access_token(sso)
        if not token:
            raise ValueError("Riot session expired")
        identity = riot.fetch_identity(token)
        puuid = identity.get("sub")
        if not puuid:
            raise ValueError("Riot account identity was unavailable")
        return token, identity, puuid
    except Exception as exc:
        raise HTTPException(401, "Riot website is not signed in or its session expired") from exc


def verify_account_session(cookies: dict, csrf: str, expected_puuid: str):
    try:
        user = riot.fetch_user(cookies, csrf)
        actual = user.get("puuid") or user.get("sub")
        if actual != expected_puuid:
            raise ValueError("Account mismatch")
    except Exception as exc:
        raise HTTPException(401, "Riot account page session is missing, expired, or belongs to another account") from exc


@app.post("/api/extension/status")
def extension_status(body: ExtensionAuthBody):
    _token, _identity, puuid = extension_identity(body.sso)
    account = db.account_by_puuid(puuid)
    if not account:
        return {"exists": False, "puuid": puuid}
    if body.account_cookies and body.account_csrf:
        verify_account_session(body.account_cookies, body.account_csrf, puuid)
        account["private"]["sso"] = body.sso
        account["private"]["account_cookies"] = body.account_cookies
        account["private"]["account_csrf"] = body.account_csrf
        db.update_account_private(account["id"], account["private"])
        try:
            if not riot.mobile_mfa_enabled(body.account_cookies, body.account_csrf):
                db.delete_account(account["id"])
                return {"exists": False, "puuid": puuid, "removed_disabled": True}
        except Exception:
            # Keep the entry when Riot's factor endpoint is temporarily unavailable.
            pass
    now = int(time.time())
    return {
        "exists": True,
        "id": account["id"],
        "name": account["name"],
        "code": get_code(account["private"]["seed"], now),
        "remaining": PERIOD - now % PERIOD,
    }


@app.post("/api/extension/accounts")
def extension_add(body: ExtensionAddBody):
    token, _identity, puuid = extension_identity(body.sso)
    if puuid != body.puuid:
        raise HTTPException(403, "The Riot session does not match this account")
    verify_account_session(body.account_cookies, body.account_csrf, puuid)
    if db.account_by_puuid(puuid):
        raise HTTPException(409, "This Riot account already exists in the vault")
    private = {
        "seed": extract_seed(body.seed),
        "puuid": puuid,
        "sso": body.sso,
        "account_cookies": body.account_cookies,
        "account_csrf": body.account_csrf,
    }
    account_id = db.create_account(body.name, password_hash(body.password), private)
    warning = None
    try:
        riot.verify_mobile_mfa(token, body.seed)
    except Exception:
        warning = "Account saved, but Riot Mobile verification failed"
    return {"id": account_id, "warning": warning}


@app.post("/api/extension/accounts/remove")
def extension_remove(body: ExtensionRemoveBody):
    _token, _identity, puuid = extension_identity(body.sso)
    account = db.account_by_puuid(puuid)
    if not account:
        raise HTTPException(404, "This Riot account is not in the vault")
    verify_account_session(body.account_cookies, body.account_csrf, puuid)
    try:
        riot.disable_mobile_mfa(body.account_cookies, body.account_csrf)
    except Exception as exc:
        raise HTTPException(409, "Riot Mobile could not be disabled. Refresh the Riot account page and try again.") from exc
    db.delete_account(account["id"])
    return {"ok": True}
