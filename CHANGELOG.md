# Changelog

All notable changes to QrLogin. Versions follow [Semantic Versioning](https://semver.org/);
0.x versions are early releases and may change.

## [0.0.1] - 2026-11-30

First release. Pre-release: see "Known limitations".

### Added
- **Passkey login by QR code.** The QR is drawn on a map item; players who cannot scan their own screen
  tap a link sent in chat. The phone confirms with fingerprint / face / screen lock (WebAuthn) and the
  login plugin logs the player in. The phone page shows the player's name.
- **Passkeys are added only after a password login** with the existing login plugin (AuthMe), checked
  when the registration starts and again when it finishes. Up to 5 passkeys per account. A new passkey
  is named after the device (from the browser's User-Agent, e.g. "iPhone (Safari)"); nobody types a name,
  and a name sent by the client is ignored.
- **Commands** (all with Tab completion and `help`; staff-only suggestions are hidden from players):
  `/qrlogin [help|doctor|reload]`, `/passkey register|list|remove|help`, and for staff
  `/passkeyadmin list|remove|info|sessions|cancel|stats|audit|help` (alias `/pka`).
  `doctor` self-checks config, login plugin, database, web server and public address.
- **English and Vietnamese** texts for the game and the phone pages (`plugins/QrLogin/lang/`).
- **Audit log** (console + `audit.log`, readable in game with `/passkeyadmin audit`), optional Discord
  webhook, chat alerts for staff (`qrlogin.alerts`), reminder to add a passkey for ranks with `qrlogin.require`.
- **Web server built in**: runs behind your HTTPS proxy / tunnel, behind Cloudflare with one extra port,
  or serves HTTPS itself from your own PEM certificate (picked up again after a renewal).
- **Storage:** SQLite (default); optional MySQL / MariaDB.
- **Developer API:** `PasskeyLoginEvent`, `PasskeyRegisterEvent`, `QrLoginAPI`.
- Bedrock players (Geyser + Floodgate) are skipped. One jar for Spigot / Paper / Folia, Java 8+, 1.8 - 1.21+.
- 47 automated tests, including the real phone page script run against the server (needs Node.js 18+).

### Security notes
- Login needs no code: only a passkey registered to that exact account can log in. A copied passkey
  (signature counter going backwards) is refused, logged and alerted.
- Wrong codes (registration), failed attempts and request rates are limited per session / per IP.
- The device name is the browser's self-reported User-Agent: a display label, not a security attribute.

### Known limitations
- **Not yet tested on a real Paper / Folia server, with real AuthMe, or on real iOS / Android phones.**
  Only compiled against hand-written API stubs and exercised by the automated tests.
- MySQL / MariaDB storage is untested; only SQLite was tested against a real database.
- Only AuthMe is supported as the login plugin.
- Setup B (Cloudflare "Flexible" + extra port) sends the Cloudflare-to-host leg as plain HTTP.
