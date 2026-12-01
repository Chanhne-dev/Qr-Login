# QrLogin

Passkey (WebAuthn) login by QR code for Minecraft servers that already use a login plugin.
The player scans a QR shown on a map item (or taps a chat link), confirms with fingerprint / face /
screen lock, and the login plugin logs them in. One jar, Java 8 bytecode, Spigot / Paper / Folia,
Minecraft 1.8 - 1.21+. Texts in English and Vietnamese.

## How it works
- Registration: log in with your password (login plugin), run `/passkey register`, scan the QR,
  enter the 4-digit code, create the passkey on your phone. The passkey is named after the device
  automatically (for example "iPhone (Safari)"), nobody types a name. The plugin only accepts a new passkey
  from a player who is logged in with the login plugin right now (checked at start and at finish).
- Login: players who own a passkey get a QR on join (or `/qrlogin`). Scan and confirm with the
  passkey, no code. A valid signature from a passkey registered to that account logs them in.
  Players who cannot scan their own screen (phone players) tap the link sent in chat instead.
- The QR map disappears when the player logs in (by passkey or by password), when the QR
  expires, and when the player leaves; the item that was in the slot is given back.
- Lost phone: the password still works; `/passkey list`, `/passkey remove <n|all>`; staff can use
  `/passkeyadmin`.

## Commands and permissions
| Command | Permission | What it does |
|---|---|---|
| `/qrlogin` | `qrlogin.use` (everyone) | show the login QR |
| `/passkey register` / `list` / `remove <n\|all>` | `qrlogin.use` | manage your own passkeys (needs a password login first) |
| `/passkeyadmin list <player\|uuid>` (alias `/pka`) | `qrlogin.admin` | list someone's passkeys |
| `/passkeyadmin remove <player\|uuid> <n\|all>` | `qrlogin.admin` | remove one or all of someone's passkeys (lost phone, stolen account) |
| `/passkeyadmin info <player\|uuid>` | `qrlogin.admin` | passkey count, online / Bedrock, pending QR of a player |
| `/passkeyadmin sessions` | `qrlogin.admin` | every QR that is waiting for a phone, with the time left |
| `/passkeyadmin cancel <player\|uuid>` | `qrlogin.admin` | cancel a pending QR and take the map away |
| `/passkeyadmin stats` | `qrlogin.admin` | accounts with a passkey, total passkeys, pending QR |
| `/passkeyadmin audit [lines]` | `qrlogin.admin` | latest audit entries (10 by default, at most 50) |
| `/qrlogin doctor` | `qrlogin.admin` | self-check: config, login plugin, database, web server, public address |
| `/qrlogin reload` | `qrlogin.admin` | reload texts (web / database settings need a restart) |
| (alerts) | `qrlogin.alerts` | failed logins and suspicious events in chat |
| (reminder) | `qrlogin.require` | reminded to add a passkey after logging in |

Bedrock players (Geyser + Floodgate) are skipped: they have no QR flow.

`/qrlogin help`, `/passkey help` and `/passkeyadmin help` list the commands the sender may use. All three commands
complete with Tab (subcommands, online player names, `all` / `1`-`5`); staff-only subcommands are never suggested
to players without `qrlogin.admin`. Staff name a player by exact name (online, or joined before) or by UUID.

## Requirements
- A supported login plugin: AuthMe (others can be added in `AuthBridges`).
- A public **HTTPS address on a domain name** that reaches the plugin's web port. Passkeys do not
  work over plain `http://` or on a bare IP address (`http://localhost` only for testing).
- Passkeys are bound to that domain. Changing `web.public-url` later invalidates all passkeys.

## Choose your setup

| Where the server runs | Use |
|---|---|
| VPS, dedicated server, your own machine (you can run a proxy or a tunnel) | **Setup A** |
| Shared Minecraft hosting (no root, no proxy) with an extra port, domain on Cloudflare | **Setup B** |
| Shared hosting with an extra port, your own certificate, no Cloudflare | **Setup C** |
| Shared hosting with no extra port and no way to run a tunnel | Not possible with this plugin |

After configuring, run `/qrlogin doctor`: it checks the web server and calls your public address.

### Setup A: reverse proxy or tunnel on the same machine
Forward `https://login.mydomain.com` to `127.0.0.1:8765`, then in `config.yml`:
```yaml
web:
  public-url: "https://login.mydomain.com"
  bind-host: "127.0.0.1"      # only the proxy / tunnel can reach the plugin
  port: 8765
  trust-forwarded-for: true
```
- **Caddy** (certificate is automatic; open ports 80 and 443; DNS `A` record -> your IP):
  ```
  login.mydomain.com {
      reverse_proxy 127.0.0.1:8765
  }
  ```
- **nginx + certbot**:
  ```nginx
  server {
      listen 443 ssl;
      server_name login.mydomain.com;
      location / {
          proxy_pass http://127.0.0.1:8765;
          proxy_set_header X-Forwarded-For $remote_addr;   # not $proxy_add_x_forwarded_for
      }
  }
  ```
- **Cloudflare Tunnel** (no open ports): `cloudflared tunnel create qrlogin`,
  `cloudflared tunnel route dns qrlogin login.mydomain.com`, and in its `config.yml`
  `ingress: - hostname: login.mydomain.com  service: http://127.0.0.1:8765` then
  `- service: http_status:404`. Run it as a service.

Do not expose port 8765 to the Internet in this setup (block it in the firewall).

### Setup B: shared Minecraft hosting, Cloudflare + one extra port
You need an **extra port** from the host (Pterodactyl: Network / Allocations; or ask support),
for example `25580`, and a domain managed on Cloudflare (free plan is enough).

1. DNS: `A` record `login` -> the host's IP address, **Proxied** (orange cloud).
2. SSL/TLS: set the encryption mode to **Flexible**. With "Automatic" Cloudflare may pick Full
   and answer with a 525 error, because the plugin itself does not speak TLS in this setup.
3. Rules > Origin Rules: when the hostname equals `login.mydomain.com`, rewrite the
   **destination port** to `25580` (available on the Free plan, any port from 1 to 65535).
4. `config.yml`:
   ```yaml
   web:
     public-url: "https://login.mydomain.com"
     bind-host: "0.0.0.0"      # 127.0.0.1 is not reachable from outside the container
     port: 25580               # the extra port from your host
     trust-forwarded-for: true
   ```
5. Test: `/qrlogin doctor`, or `curl -i https://login.mydomain.com/s/aaaaaaaaaaaaaaaaaaaaaa` must answer `410`.

Trade-offs of Setup B, so you can decide:
- Cloudflare -> host travels as plain HTTP (Flexible). Cloudflare itself recommends Full or
  Full (strict) for sensitive data. Here an eavesdropper on that path could see the session link
  (single use, valid 60 seconds, useless without the passkey) and the passkey's signed response
  (not secret). No password and no private key ever passes through it.
- The extra port is reachable directly from the Internet, bypassing Cloudflare. The pages are
  public anyway and POSTs from a foreign Origin are refused, but with `trust-forwarded-for: true`
  someone connecting directly could fake their IP and dodge the per-IP rate limit. Wrong-code
  attempts stay capped per session (3). If your host has a firewall, allow Cloudflare's IP ranges only.
- Not tested end to end on a real host; it follows Cloudflare's documentation for Origin Rules and
  Flexible mode.

### Setup C: shared hosting, extra port, your own certificate (no Cloudflare)
The plugin serves HTTPS itself on the extra port.
1. DNS: `A` record `login` -> the host's IP (not proxied). Get a certificate for that domain on any
   machine (for example certbot with a DNS challenge) and upload `fullchain.pem` and `privkey.pem`
   to `plugins/QrLogin/tls/`. The key must be unencrypted PKCS#8 (`BEGIN PRIVATE KEY`); convert with
   `openssl pkcs8 -topk8 -nocrypt -in privkey.pem -out privkey-pkcs8.pem` if needed.
2. `config.yml`:
   ```yaml
   web:
     public-url: "https://login.mydomain.com:25580"   # the port is part of the address
     bind-host: "0.0.0.0"
     port: 25580
     tls:
       enabled: true
       cert-file: "tls/fullchain.pem"
       key-file: "tls/privkey.pem"
   ```
3. Renew the certificate yourself (about every 90 days) and replace the files: the plugin picks up a
   changed certificate within 6 hours without a restart. A broken replacement keeps the old one.
4. The port makes the URL longer, so the QR is denser: keep the domain short.

## Languages
`language: "en"` or `"vi"` in `config.yml`. The files are copied to `plugins/QrLogin/lang/` on first run;
edit them, or copy one (`fr.yml`) and set `language: "fr"`. Missing texts fall back to the bundled English.
`/qrlogin reload` applies changes. If an old `config.yml` still has a `messages:` section, it overrides
the language file: delete it.

## Audit log and alerts
Logins, registrations, removals and suspicious events (too many wrong codes or failed attempts, a copied
passkey) go to the console and `plugins/QrLogin/audit.log` (rotated at 1 MB). Set `audit.discord-webhook`
to also post selected events to Discord. Staff with `qrlogin.alerts` get failed logins and suspicious
events in chat.

## For developers
- Events (fired on the player's thread): `PasskeyLoginEvent`, `PasskeyRegisterEvent` in `dev.chanhne.qrlogin.api`.
- `QrLoginAPI.isAvailable()`, `hasPasskey(uuid)`, `passkeyCount(uuid)`: query the database, not for the main thread.
- Another login plugin: implement `AuthBridge` (`isAuthenticated`, `forceLogin`) in `bridge/` and add it to `AuthBridges.detect()`.

## AuthMe
- Allow the command for players who are not logged in yet, in AuthMe's `config.yml`:
  `settings.restrictions.allowCommands` must contain `/qrlogin`.
- If AuthMe protects the inventory before login (`ProtectInventoryBeforeLogIn`) the QR map may
  not be visible: the chat link still works.

## Project layout
One folder (package under `dev.chanhne.qrlogin`) per feature:

| Folder | What it does |
|---|---|
| `QrLoginPlugin` (root) | plugin entry point: wires everything together, dispatches the commands |
| `config/` | `Settings` (config.yml) and `Messages` (language files) |
| `command/` | `/passkey`, `/passkeyadmin` (staff tools), `/qrlogin doctor`, help and Tab completion |
| `flow/` | what happens to a player: QR on join, link, watching the session, completing the login |
| `session/` | QR sessions and the login / registration state machine (no Bukkit types) |
| `passkey/` | WebAuthn on top of the Yubico library, and the credential database |
| `web/` | the phone side: HTTP(S) server, pages, TLS from PEM files |
| `qrmap/` | drawing the QR on a map item and protecting that item |
| `bridge/` | link to the server's login plugin (AuthMe) |
| `audit/` | audit log, Discord webhook |
| `diag/` | the self-check behind `/qrlogin doctor` |
| `compat/` | Minecraft-version differences, Spigot chat links, Floodgate detection |
| `api/` | events and the small API for other plugins |
| `util/`, `libs/qrcodegen/` | JSON quoting; the bundled QR generator (MIT, see NOTICE.txt) |

Tests mirror these folders in `src/test/java`; test resources are in `src/test/resources`.

## Releasing
The version lives in `pom.xml` only (`plugin.yml` takes it from there). To publish, for example 0.0.1:

    # 1. set <version> in pom.xml, add a section to CHANGELOG.md and a file .github/release-notes/<version>.md
    git add -A && git commit -m "QrLogin 0.0.1"
    git tag -a v0.0.1 -m "QrLogin 0.0.1"
    git push origin main --tags

Pushing the tag starts `.github/workflows/release.yml`: it checks that the tag matches the pom version,
runs the tests, builds the jar and creates the GitHub release with the jar and its SHA-256 (versions
starting with `0.` are marked as pre-release). Without GitHub Actions:

    mvn -q clean verify
    gh release create v0.0.1 target/QrLogin-0.0.1.jar --prerelease --title "QrLogin 0.0.1" \
        --notes-file .github/release-notes/0.0.1.md

If the repository is public, anyone can download the attached jar: use a private repository if the plugin is sold.

## Build and test
    mvn -q clean package        # -> target/QrLogin-0.0.1.jar
    mvn test                    # passkey, session, audit, TLS, language and browser-script tests

The end-to-end test runs the real phone page script with Node.js 18+ and skips itself without Node.
`src/test/resources/tls` holds throw-away test certificates: never use them anywhere real.

## Troubleshooting
- **`NoClassDefFoundError: com/yubico/webauthn/...` when the plugin enables** (or the console says "A library is
  missing from QrLogin's jar"): the jar on the server does not contain the libraries. Only the jar made by
  `mvn clean package` bundles them: install `target/QrLogin-<version>.jar`. Do not use `target/original-*.jar`,
  a jar exported by the IDE ("Build Artifacts"), or `target/classes`. Check the jar:
  `jar tf target/QrLogin-0.0.1.jar | grep yubico` must list `dev/chanhne/qrlogin/libs/yubico/...` (and no `com/yubico/`).
- **"Request refused." on the phone:** open the page through exactly `web.public-url`; run `/qrlogin doctor`.
- **The QR map does not appear:** AuthMe may hide the inventory before login; use the chat link.

## Notes
- Storage: SQLite file `plugins/QrLogin/passkeys.db` (the driver is bundled with Spigot/Paper).
  `database.type: mysql` is available for networks sharing passkeys, but has not been tested yet.
- Keep `public-url` short: it is encoded in the QR (about 100 characters of URL is comfortable).
- Off-hand protection is registered only when PlayerSwapHandItemsEvent exists (1.9+).
