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
from .version import BUILT_AT, COMMIT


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
        "default-src 'self'; script-src 'self' https://static.cloudflareinsights.com; "
        "style-src 'self'; img-src 'self' blob: data:; "
        "connect-src 'self' https://cloudflareinsights.com https://static.cloudflareinsights.com; "
        "frame-ancestors 'none'"
    )
    if (
        request.url.path == "/"
        or request.url.path.startswith("/api/")
        or request.url.path.endswith((".css", ".js"))
    ):
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
    if os.getenv("COOKIE_SECURE") == "1":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


_attempts: dict[str, dict] = {}
_attempt_lock = threading.Lock()
MAX_ATTEMPTS = 10
ATTEMPT_WINDOW = 60
COOLDOWN = 180


def _attempt_state(key: str):
    return _attempts.setdefault(key, {"timestamps": [], "blocked_until": 0.0})


def _cooldown_message(remaining: int) -> str:
    if remaining >= 60:
        minutes = remaining // 60
        seconds = remaining % 60
        return f"Too many attempts. Try again in {minutes}m {seconds}s."
    return f"Too many attempts. Try again in {remaining}s."


def check_attempts(key: str):
    now = time.time()
    with _attempt_lock:
        state = _attempt_state(key)
        if state["blocked_until"] > now:
            remaining = max(1, int(state["blocked_until"] - now))
            raise HTTPException(429, _cooldown_message(remaining))
        state["timestamps"] = [t for t in state["timestamps"] if t > now - ATTEMPT_WINDOW]
        if len(state["timestamps"]) >= MAX_ATTEMPTS:
            state["blocked_until"] = now + COOLDOWN
            state["timestamps"] = []
            raise HTTPException(429, _cooldown_message(COOLDOWN))


def failed_attempt(key: str):
    now = time.time()
    with _attempt_lock:
        state = _attempt_state(key)
        state["timestamps"].append(now)
        recent = [t for t in state["timestamps"] if t > now - ATTEMPT_WINDOW]
        if len(recent) >= MAX_ATTEMPTS:
            state["blocked_until"] = now + COOLDOWN
            state["timestamps"] = []


def clear_attempts(key: str):
    with _attempt_lock:
        _attempts.pop(key, None)


class LoginBody(BaseModel):
    password: str


class QuickUnlockBody(BaseModel):
    username: str
    password: str


class QRBody(BaseModel):
    value: str


class ExtensionAuthBody(BaseModel):
    sso: dict
    riot_mobile_enabled: bool | None = None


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
    return db.list_accounts(limit=18, newest=True)


@app.get("/api/source")
def source_info():
    archive = Path("static/roti-vault-extension.zip")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest() if archive.exists() else None
    return {
        "repository": "https://github.com/imanrep/riot-web-mfa",
        "extension_sha256": digest,
        "commit": COMMIT,
        "built_at": BUILT_AT,
    }


def issue_unlock(account_id: int) -> str:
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
    return token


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
    return {"token": issue_unlock(account_id), "expires_in": 900}


@app.post("/api/quick-unlock")
def quick_unlock(body: QuickUnlockBody, request: Request):
    key = f"quick:{request.client.host if request.client else 'unknown'}"
    check_attempts(key)
    row = db.account_by_name(body.username)
    if not row or not password_matches(row["password_hash"], body.password):
        failed_attempt(key)
        time.sleep(0.4)
        raise HTTPException(401, "Username or Master Password are incorrect")
    clear_attempts(key)
    token = issue_unlock(row["id"])
    return {"token": token, "id": row["id"], "name": row["name"]}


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


@app.post("/api/extension/status")
def extension_status(body: ExtensionAuthBody):
    _token, _identity, puuid = extension_identity(body.sso)
    account = db.account_by_puuid(puuid)
    if not account:
        return {"exists": False, "puuid": puuid}
    account["private"]["sso"] = body.sso
    db.update_account_private(account["id"], account["private"])
    if body.riot_mobile_enabled is False:
        db.delete_account(account["id"])
        return {"exists": False, "puuid": puuid, "removed_disabled": True}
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
    db.delete_account(account["id"])
    return {"ok": True}
