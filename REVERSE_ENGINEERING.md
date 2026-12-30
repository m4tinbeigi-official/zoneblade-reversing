# ZoneBlade VPN 1.0.13 — Reverse Engineering Report

Target: `fnaldommmkbploemllggnfgbhgdjnmbp` (Chrome MV3, WXT + React + rolldown build)
Analyst note: static analysis + live network probing, 2026-12-30. No auth bypass attempted; existing local tokens were only decoded, not exfiltrated.

## 1. Publisher

| Field | Value |
|---|---|
| Company | **Scoritz Limited** (England, company no. **03426573**, VAT 699 3624 73) |
| Address | The Loft, Unit 11, Hunthay Business Park, Axminster, Devon EX13 5RJ, GB |
| Contact | hello@scoritz.com, support@ / privacy@zoneblade.com |
| Domain | zoneblade.com — registered **2026-10-16** via Cloudflare Registrar, NS resuzanne.ns.cloudflare.com |
| Other domain | scoritz.com — registered **2002-01-05** (same registrant org, redacted) |
| Store | Chrome Web Store, ~9k users, 3.1★ / 7 ratings, last update 16 Dec 2026 |

Conclusion: extension is **first-party** for a UK-registered company, not a clone/reskin. Very new domain (2 months old) on an old holding company.

## 2. Infrastructure map (verified live)

| Host / endpoint | Resolves to | Owner | Role |
|---|---|---|---|
| `api.zoneblade.com` | 188.114.96.3 / 97.3 | **Cloudflare** (proxied) | REST API, `/health` → `{"status":"ok","service":"api"}` |
| `zoneblade.com` | Cloudflare (FRA edge) | Cloudflare + **Caddy** origin | Marketing site, `/ip`, `/human-check`, `/bye` |
| `*.gw.zoneblade.com` (e.g. `us.gw`, `de.gw`, `zz.gw`) | **3.125.224.77** | **AWS EC2 eu-central-1 (Frankfurt)**, AS16509 | Premium/gateway HTTPS proxy |
| `gb.free.zoneblade.com` | 13.135.234.250 | AWS EC2 **eu-west-2 London** | Free-tier exit (UK) |
| `de.free.zoneblade.com` | 63.183.77.25 | AWS EC2 eu-central-1 Frankfurt | Free-tier exit (DE) |
| `us.free.zoneblade.com` | 13.216.149.9 | AWS EC2 **us-east-1 Ashburn** | Free-tier exit (US) |
| `jp.free.zoneblade.com` | 57.180.173.49 | AWS EC2 **ap-northeast-1 Tokyo** | Free-tier exit (JP) |
| `au.free.zoneblade.com` | 13.140.73.21 | **Contabo** `vmi3761117.contaboserver.net`, Sydney | Free-tier exit (AU) |

Key finding: **`*.gw.zoneblade.com` is a wildcard DNS → one single EC2 IP for every country.** Country is chosen by SNI/hostname, not by server location. The AWS region of that box (eu-central-1) has nothing to do with the country the user picks — the box is a *gateway* (multi-tenant chained proxy), and the actual exit IP is picked server-side. Free tier, by contrast, has one real per-country VM each.

TLS on gateway: Let's Encrypt `CN=*.gw.zoneblade.com` (issuer YE1, exp 2027-03-17). Health probe: `GET /health` → `{"status":"ok"}`. Data path ports: gateway 4863 / 4864 on localhost in dev constants; production is 443.

## 3. Protocol — it is not a VPN, it is an authenticated HTTPS forward proxy

Manifest permissions tell the story: `proxy`, `webRequest`, `webRequestAuthProvider`, `privacy`, `cookies`, `browsingData`. No native messaging, no WireGuard/Shadowsocks/VLESS/Trojan code anywhere in the bundle. Traffic is Chromium's plain CONNECT over TLS/1.1 to the gateway.

Proxy hostname grammar (from `Oe()` / `ke()` in background.js):

```
<country>[.<zone>].zoneblade.com      zone ∈ {gw, free}
host = (tabId ? `t<tabId>-` : ``) + country.toLowerCase() + "." + zone + ".zoneblade.com"
e.g.  de.gw.zoneblade.com   t42-jp.gw.zoneblade.com   gb.free.zoneblade.com
```

Port always **443**.

PAC script is generated client-side (`Le()` / `ze()` / `Re()`) and installed via
`chrome.proxy.settings.set({mode:'pac_script', pacScript:{data, mandatory:true}})`, scope `regular` (+ incognito if allowed).
PAC hardening built in:
- bypass localhost/`.local`, `127.0.0.0/8`, IPv6 loopback/ULA/link-local
- bypass RFC1918 (`10/8`, `172.16/12`, `192.168/16`, `169.254/16`)
- **never proxy its own control plane**: `.gw.<apex>`, `.free.<apex>`, `api.<apex>` → DIRECT
- always `HTTPS host:port` (TLS to proxy, CONNECT inside)
Also sets `privacy.network.webRTCIPHandlingPolicy = disable_non_proxied_udp` and disables network prediction.

Per-tab routing = **per-tab proxy hostname**. One gateway IP, hostname is the routing key. Tab groups carry the country in the group title (`te(title)` parse), tabId embedded so auth can be scoped per tab.

## 4. Authentication

Proxy auth is HTTP Basic, injected by `webRequest.onAuthRequired` (asyncBlocking) only when the challenger is `isProxy` and its host parses to a zoneblade zone — i.e. it refuses to answer auth challenges from any other proxy.

```
username = <device access token>          // JWT, Ed25519 (alg EdDSA)
password = "country-DE" [ ";session-<6-10 lowercase alnum>" ] [ ";via-<ip>" ]
```

Zod schema `fc` verified: `deviceToken` 1–2048 chars, `country` `^[A-Z]{2}$`, `session` `^[a-z0-9]{6,10}$`, `via` `^[0-9a-f:.]{2,45}$`.
Live probe: unauthenticated and wrong-creds CONNECT both return
`HTTP/1.1 407 Proxy Authentication Required`, `server: ProxyChain`, `Proxy-Authenticate: Basic realm="ProxyChain"` → gateway is a chained proxy daemon; "ProxyChain" is its upstream-facing product name.

Token check path: `POST/GET http://signin.zoneblade.invalid/<sha256(token)[0:32]>` with `{proxyHost} <hash>` as cache key, expects **204**; `.invalid` TLD is a deliberate sinkhole — it only works because the gateway intercepts that hostname. Clock-aligned 45s window, re-check alarm.

## 5. API surface (api.zoneblade.com, `/api/v1`)

```
POST /devices                          register (body: label + optional humanToken) → deviceId/token pair
POST /devices/puzzle                   human-check challenge {challenge,bits} → proof-of-work
GET  /devices/current                  → deviceId, plan, account, status
POST /devices/refresh                  rotate access token
POST /devices/current/link-code        6-char device link code
POST /devices/current/sign-out
POST /devices/current/buy-link         premium purchase deep link
GET  /devices                          list devices (max 10)
POST /billing/manage/device-link       attach device to web account
GET  /usage                            month/allowance/used/deviceBytes/ownExitBytes/byCountry/hours
```

Errors are RFC7807 problem+json. Live: unauth `GET /devices/current` → 401 `"A device token is required"`; `POST /devices` → 400 zod path error on `label`; `POST /devices/puzzle` → 403 `"Too many new installs right now"`.
`/openapi.json`, `/docs` → 404. No schema leak.

Human check = **SHA-256 proof-of-work**, not a captcha: `$c({challenge,bits})` brute-forces nonce `n.toString(36)` until `sha256("${challenge}:${nonce}")` has `bits` leading zero bits, submits `"puzzle:<challenge>:<nonce>"`. There is also an iframe to `zoneblade.com/human-check` (postMessage `zoneblade-human-check-parent`) for the browser-side UI.

## 6. Plans and entitlements (hardcoded client-side)

```js
free:    { allowanceBytes: 1e9 (1 GB/mo), countryTabs: 1,  siteRules: 3,  allCountries: false }
premium: { allowanceBytes: 15e9 (15 GB/mo), countryTabs: null, siteRules: null, allCountries: true }
FREE_COUNTRIES = ["GB","DE","US","JP","AU"]
```
Wait — 15 GB is premium *allowance*, not "unlimited"; `countryTabs: null` = unlimited country tabs.
Fair-use status enum: `ok | slow | stop`, plus `suspended`, `busyCountries`, `busyToday`, `slowCountries`, `usedUp`. "own-exit" is a server-side routing mode (`upstream | own-exit | direct`) — users with their own exit node get their traffic routed to it; the extension only forwards a `via-<ip>` password tag.

## 7. Data collection / telemetry

`removalTally` (local) counts `pagesOk/pagesFailed`, error-code histogram (max 12 keys + OTHER), problem-reason histogram.
`uninstallUsage`: month, monthBytes, earlierBytes, cached from `/api/v1/usage` for 15 min.
On uninstall, `runtime.setUninstallURL` fires to site `/bye` with query params:
`browser, v, setup, days, mb, age, on, mode, plan, status, country, pagesOk, pagesFailed, errors(A:1,B:2), problems(...), agreed, steps`.
This is an analytics beacon fired *by the browser on uninstall* — it survives extension removal. No visited-URL/hostname data is in it (only counters and country), which matches the "no logs of sites you visit" claim. It does disclose: setup state, days installed, MB used, tab-mode, plan, chosen country, error profile.
No third-party analytics SDK, no remote JS, no `eval`, no external CDN — all code is local to the CRX (flagged only wxt.dev / react.dev / json-schema URLs in comments).

## 8. Local storage (LevelDB, `Local Extension Settings/<id>/000003.log`)

Keys observed flat: `deviceSession`, `selectedCountry`, `enabled`, `needsHumanCheck`, `websiteSignIn`, `uninstallUsage`, `removalTally`, `setupSteps`, `consent`, per-tab session ids, plan cache.
`deviceSession` holds **full plaintext**: `accessToken` (JWT), `refreshToken` (32-char opaque), `deviceId` (UUIDv7), `plan`, `account.email`.
JWT: `alg Ed25519, kid _QyeSJZJbSO9OFabYelOVu5urNpjLONMoCneSsQGB6M`, claims `iss/aud: zoneblade`, `sub`=deviceId, `acc`=account UUID, `plan`, TTL **900 s**.
Security note: any process that can read the profile dir (or any extension with the same host permissions) gets a 15-minute renewable session. Tokens are not encrypted at rest (Chromium LevelDB), which is standard, but combined with `refreshToken` it is long-lived.

## 9. Architecture verdict

```
Chrome  ──CONNECT(tls)──►  <cc>.gw.zoneblade.com:443  (1× AWS EC2, eu-central-1)
                              │  ProxyChain daemon
                              ├─ auth: Basic(deviceJWT, country-XX;session-…)
                              └─► upstream pool / own-exit / direct   (exit IP chosen server-side)
        ──CONNECT(tls)──►  <cc>.free.zoneblade.com:443  (per-country AWS EC2, Contabo for AU)
                              └─ free egress, 1 GB/mo, 1 country tab, 3 site rules
```

Design is sound and honest for a browser-only VPN: PAC-based per-tab/per-group country routing, strict local/RFC1918 bypass, no WebRTC leakage, control plane excluded from the tunnel, token never leaves as a cookie (proxy password, not header on sites). Weaknesses: single-IP gateway = single point of failure and easy to be blocked/rate-limited by SNI-filtering firewalls (it *is* a plain TLS-to-hostname pattern, trivially fingerprintable); domain is 2 months old; free tier rides cheap VMs (one on Contabo) — throughput/latency will be poor; uninstall beacon is a privacy smell even if benign.

## 10. Reproduction commands

```bash
dig +short us.gw.zoneblade.com de.gw.zoneblade.com zz.gw.zoneblade.com   # all 3.125.224.77
dig +short gb.free.zoneblade.com de.free.zoneblade.com us.free.zoneblade.com   # per-country EC2
curl -s https://us.gw.zoneblade.com/health                               # {"status":"ok"}
curl -s https://api.zoneblade.com/health                                 # {"status":"ok","service":"api"}
curl -sD- -x https://us.gw.zoneblade.com:443 https://example.com/ -o /dev/null   # 407 ProxyChain
openssl s_client -connect us.gw.zoneblade.com:443 -servername us.gw.zoneblade.com </dev/null \
  | openssl x509 -noout -subject -issuer                                 # CN=*.gw.zoneblade.com
```
