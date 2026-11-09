# Riot 2FA Web Vault

A self-hosted web interface for accounts enrolled in Riot Mobile MFA. Each account has its own independent vault password and exposes a live SHA-256 TOTP and Riot Client QR sign-in. There is no shared administrator password.

> This uses undocumented Riot interfaces adapted from [Askin242/RiotGames-Mobile-2FA-Bypass](https://github.com/Askin242/RiotGames-Mobile-2FA-Bypass) (MIT). It is not affiliated with Riot Games. APIs may change, and account sharing may violate Riot's terms. Use only with accounts you own and control.

![Riot Web MFA](readme-static/website.png)

## Setup

1. Install Python 3.11–3.14 (some dependencies may not yet support Python 3.15).
2. Create and activate a virtual environment.
3. Install dependencies:

   ```powershell
   pip install -r requirements.txt
   ```

4. Copy `.env.example` to `.env` and set a strong `MASTER_KEY`. `python run.py` loads this file automatically.
5. Start the persistent server:

   ```powershell
   python run.py
   ```

6. Open `http://127.0.0.1:8000`.

## Add an account

Install the companion extension from `extension/` as an unpacked Chrome/Brave extension. Sign in at `account.riotgames.com`, open the extension, create the account's vault password, and click **Add Account**. The extension enables Riot Mobile from Riot's own page and sends the seed/session over HTTPS to this vault.

![Extension installation](readme-static/install-extension.png)

Account passwords must contain at least three characters.

Riot Mobile uses a six-digit, 30-second HMAC-SHA256 TOTP. This differs from the more common SHA-1 authenticator default, but it is still the standard TOTP construction with SHA-256. Manual seed entry is intentionally not available.

After unlocking, **Share app screen** opens the browser's screen/window chooser. Select Riot Client and capture stops automatically after its QR is detected. The confirmation shows only the approximate city and country returned by reverse-geocoding Riot's coordinates.

## Production security

- Put the app behind HTTPS and set `COOKIE_SECURE=1`.
- Do not expose Uvicorn directly; use Caddy, nginx, or a zero-trust tunnel.
- Back up `data/vault.db` and the generated `data/master.key` together. Losing the key makes the vault unrecoverable.
- Restrict access at the reverse proxy in addition to account passwords.
- Unlock tokens expire after 15 minutes.

## Notes

- Account names are intentionally visible before unlock, as requested.
- Seeds and Riot cookies are encrypted at rest with AES-256-GCM.
- Account passwords are hashed with Argon2id and are never stored in plaintext.
- The Riot password is entered only on Riot's own account page and is never read or stored by the extension or vault.
