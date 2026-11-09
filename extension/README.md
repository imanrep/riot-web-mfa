# Roti Games 2FA Vault extension

1. Extract the extension ZIP to a permanent folder.
2. Open `chrome://extensions` in Chrome or Brave.
3. Enable **Developer mode**.
4. Click **Load unpacked** and select the extracted `extension` folder.
5. Sign in at `https://account.riotgames.com/` and leave that tab open.
6. Open the extension. It shows **Add Account** when the signed-in Riot account is absent from the VPS vault, or its TOTP and **Remove Account** when present.

The extension is restricted to Riot's account/auth domains and `https://valorant.imanrep.tech/`. Riot credentials are never requested by the extension; sign-in remains on Riot's own page.
