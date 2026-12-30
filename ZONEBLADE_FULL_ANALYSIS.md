# ZoneBlade VPN — Reverse Engineering & Panel Outbound Integration

**Target:** ZoneBlade VPN `1.0.13` (Chrome MV3 extension `fnaldommmkbploemllggnfgbhgdjnmbp`)
**Publisher:** Scoritz Limited (England, company `03426573`, VAT `699 3624 73`)
**Analysis date:** 2026-12-30 · all results below are from live probes, not inference from code alone

---

## Executive summary

ZoneBlade is **not a VPN**. It is an authenticated **HTTPS forward proxy** (HTTP `CONNECT` inside TLS) used through Chromium's `proxy` API. The extension is a thin client: it generates a PAC script, sets proxy auth headers, and lets a server-side gateway pick the exit country.

The gateway can be driven from **any** proxy-capable client (Xray, sing-box, Mihomo, curl) — that is what makes it usable as an outbound in a Sanaei / 3x-ui panel. Two hard constraints make that integration fragile:

1. The proxy credential is a **device JWT with a 900-second TTL** that must be rotated via a single-use refresh token.
2. The gateway is a **single IP** (`3.125.224.77`) for every country — country selection happens by **SNI**, not by IP.

Verified working countries at time of analysis: **DE, GB, AU, JP**. `US` accepted auth but its upstream never answered (server-side fault, 3 separate retries over 60 s).

---

## 1. Publisher & provenance

| Field | Value |
|---|---|
| Company | **Scoritz Limited**, England |
| Company number | `03426573` |
| VAT | `699 3624 73` |
| Address | The Loft, Unit 11, Hunthay Business Park, Axminster, Devon EX13 5RJ, GB |
| Contact | `hello@scoritz.com`, `support@zoneblade.com`, `privacy@zoneblade.com` |
| Product domain | `zoneblade.com` — created **2026-10-16** (Cloudflare Registrar), NS `rex.ns.cloudflare.com`, `suzanne.ns.cloudflare.com` |
| Corporate domain | `scoritz.com` — created **2002-01-05** (same redacted registrant) |
| Chrome Web Store | ~9,000 users, 3.1★ / 7 ratings, last update 16 Dec 2026 |

The extension is first-party (same entity as the store listing), not a reskin. The product domain is brand new on top of an old holding company.

---

## 2. Infrastructure map

| Host | Resolves to | Owner | Role |
|---|---|---|---|
| `api.zoneblade.com` | `188.114.96.3`, `188.114.97.3` | Cloudflare (proxied) | REST API |
| `zoneblade.com` | Cloudflare, FRA edge | Cloudflare → **Caddy** origin | Marketing, `/ip`, `/human-check`, `/bye` |
| `*.gw.zoneblade.com` (**all countries**) | **`3.125.224.77`** | **AWS EC2 eu-central-1 (Frankfurt)**, AS16509 | Gateway HTTPS proxy — premium + free |
| `gb.free.zoneblade.com` | `13.135.234.250` | AWS EC2 eu-west-2 (London) | Free exit GB |
| `de.free.zoneblade.com` | `63.183.77.25` | AWS EC2 eu-central-1 (Frankfurt) | Free exit DE |
| `us.free.zoneblade.com` | `13.216.149.9` | AWS EC2 us-east-1 (Ashburn) | Free exit US |
| `jp.free.zoneblade.com` | `57.180.173.49` | AWS EC2 ap-northeast-1 (Tokyo) | Free exit JP |
| `au.free.zoneblade.com` | `13.140.73.21` | **Contabo** `vmi3761117.contaboserver.net` (Sydney) | Free exit AU |

### Key topology finding

```
dig +short us.gw.zoneblade.com     -> 3.125.224.77
dig +short de.gw.zoneblade.com     -> 3.125.224.77
dig +short zz.gw.zoneblade.com     -> 3.125.224.77   # wildcard, any label works
```

Every country label resolves to **one** IP. The country is a **hostname/SNI routing key**, not a server location. The gateway box lives in Frankfurt regardless of what country you ask for; the real exit IP is chosen server-side from the upstream pool.

The `*.free.*` zone is the opposite: one real VM per country, hardcoded A records (no wildcard — `zz.free.zoneblade.com` does not resolve).

TLS on the gateway: Let's Encrypt `CN=*.gw.zoneblade.com`, issuer `YE1`, valid `2026-12-17` → `2027-03-17`. Health endpoint `GET /health` → `200 {"status":"ok"}` with no auth required.

---

## 3. Protocol

Manifest permissions: `proxy`, `webRequest`, `webRequestAuthProvider`, `privacy`, `cookies`, `browsingData`, `declarativeNetRequest`, `tabGroups`, `alarms`, `storage`, `contextMenus`.

There is **no** WireGuard, Shadowsocks, VLESS, Trojan, or sing-box code anywhere in the bundle. All traffic is Chromium's `CONNECT` over TLS/1.1 to the gateway.

### Proxy hostname grammar

Derived from `Oe()` and `ke()` in `background.js`:

```
host = (tabId ? `t<tabId>-` : ``) + country.toLowerCase() + "." + zone + ".zoneblade.com"
zone ∈ { gw, free }
port = 443 always

de.gw.zoneblade.com
t42-jp.gw.zoneblade.com      # tab 42 pinned to Japan
gb.free.zoneblade.com
```

`ke()` is the reverse parser and validates strictly: exactly one label before the zone, optional `t<digits>-` prefix, country must match `/^[A-Z]{2}$/`.

### PAC script

Generated client-side (`Le()`, `ze()`, `Re()`) and installed via:

```js
chrome.proxy.settings.set({
  scope: "regular",
  value: { mode: "pac_script", pacScript: { data, mandatory: true } }
})
```

Built-in PAC hardening:

- bypass `localhost`, `.local`, `.localhost`, IPv6 loopback `::1`, `fe80::/10`, `fc00::/7`
- bypass `127.0.0.0/8`, `10/8`, `172.16/12`, `192.168/16`, `169.254/16`
- **never proxy its own control plane**: `.gw.<apex>`, `.free.<apex>`, `api.<apex>` → `DIRECT`
- always emits `HTTPS host:port` (TLS to the proxy, `CONNECT` inside)
- also sets `privacy.network.webRTCIPHandlingPolicy = disable_non_proxied_udp` and disables network prediction

Per-tab routing is implemented purely by giving each tab a different proxy hostname. Tab groups carry the country in the group title.

---

## 4. Authentication

Proxy auth is HTTP **Basic**, injected by `webRequest.onAuthRequired` with `asyncBlocking`. The listener refuses to answer challenges from anything that is not a zoneblade gateway:

```js
function Qe(e, t) {                       // is this challenge ours?
  return e.isProxy && e.challenger.port === t.port && ke(e.challenger.host, t.base) !== null
}
```

Credential layout (`pc()` in the shared chunk):

```
username = <device access token>          // Ed25519 JWT
password = "country-DE" [";session-ab12cd9"] [";via-104.28.x.x"]
```

Validated by the Zod schema `fc`:

| field | rule |
|---|---|
| `deviceToken` | 1–2048 chars |
| `country` | `^[A-Z]{2}$` (uppercase only) |
| `session` | `^[a-z0-9]{6,10}$`, optional |
| `via` | `^[0-9a-f:.]{2,45}$`, optional |

### Token check path

```
GET/POST http://signin.zoneblade.invalid/<sha256(token).slice(0,32)>
  header-free; gateway matches on {proxyHost} + hash
  success = 204
```

`.invalid` is a reserved TLD — this hostname is a **deliberate sinkhole** that only works because the gateway intercepts it. Re-check runs on a 45-second alarm window aligned to token expiry.

### Live probe behaviour

```
no creds    -> 407 Proxy Authentication Required
               server: ProxyChain
               Proxy-Authenticate: Basic realm="ProxyChain"
bad creds   -> 407 (identical)
valid token -> 200 tunnel
```

`server: ProxyChain` identifies the gateway as a chained-proxy daemon, not a bespoke implementation.

---

## 5. API surface

Base: `https://api.zoneblade.com` · prefix `/api/v1` · errors are RFC 7807 `application/problem+json`

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/devices` | register device — body `{label, humanToken?}` |
| `POST` | `/devices/puzzle` | get human-check challenge `{challenge, bits}` |
| `POST` | `/devices/refresh` | rotate tokens — body `{refreshToken}` |
| `GET` | `/devices/current` | device state + fair-use status |
| `GET` | `/devices` | list devices (max 10) |
| `POST` | `/devices/current/link-code` | 6-char code to attach to web account |
| `POST` | `/devices/current/sign-out` | revoke |
| `POST` | `/devices/current/buy-link` | premium purchase deep link |
| `POST` | `/billing/manage/device-link` | open subscription portal |
| `GET` | `/usage` | month, allowance, used, per-country, hourly |

`/openapi.json`, `/docs`, `/api/openapi` all return `404` — no schema leak.

### Human check is proof-of-work, not a CAPTCHA

```js
async function $c({challenge, bits}) {
  for (let n = 0; ; n += 1000) {
    const cands = Array.from({length: 1000}, (_, i) => (n + i).toString(36));
    const idx = (await Promise.all(cands.map(c =>
      crypto.subtle.digest("SHA-256", enc(`${challenge}:${c}`))
    ))).findIndex(d => leadingZeroBits(new Uint8Array(d)) >= bits);
    if (idx >= 0) return `puzzle:${challenge}:${cands[idx]}`;
  }
}
```

Find a base36 nonce whose `sha256("<challenge>:<nonce>")` has `bits` leading zero bits, submit it as `humanToken`. There is also an iframe to `zoneblade.com/human-check` (postMessage channel `zoneblade-human-check-parent`) for the in-extension UI.

Reimplemented in `register_device.py`; verified against the real endpoint.

---

## 6. Plans & entitlements (hardcoded client-side)

```js
free:    { allowanceBytes: 1e9,  countryTabs: 1,    siteRules: 3,    allCountries: false }
premium: { allowanceBytes: 15e9, countryTabs: null, siteRules: null, allCountries: true }
FREE_COUNTRIES = ["GB", "DE", "US", "JP", "AU"]
```

Premium is **15 GB/month**, not unlimited. `countryTabs: null` means unlimited country tabs.

Fair-use state enum: `suspended`, `fairUse: ok|slow|stop`, `busyCountries`, `busyToday`, `slowCountries`, `usedUp`. Server-side routing modes: `upstream | own-exit | direct` — `own-exit` lets a user route through their own node; the extension only forwards a `via-<ip>` tag.

Live status for a fresh free device:

```json
{"deviceId":"01xxxxxx-…","plan":"free","account":null,
 "status":{"suspended":false,"fairUse":"ok","busyCountries":[],
           "busyToday":[],"slowCountries":[],"usedUp":false}}
```

Live usage after the test run:

```json
{"month":"2026-12","allowanceBytes":1000000000,"usedBytes":53707,
 "overAllowance":false,
 "byCountry":{"DE":12759,"AU":12740,"JP":12761,"US":2684,"GB":12763}}
```

---

## 7. Telemetry

Two local counters feed an **uninstall beacon**:

- `removalTally` — `{installedAt, pagesOk, pagesFailed, errors, problems}`, error histogram capped at 12 keys + `OTHER`
- `uninstallUsage` — `{at, month, monthBytes, earlierBytes}`, cached from `/api/v1/usage` for 15 min

On uninstall, `chrome.runtime.setUninstallURL()` fires:

```
https://zoneblade.com/bye?browser=chrome&v=1.0.13
  &setup=1&days=N&mb=N&age=N&on=1&mode=multi&plan=free&status=connected
  &country=DE&pagesOk=N&pagesFailed=N&errors=…&problems=…&agreed=1&steps=…
```

This beacon is fired **by the browser on uninstall** and therefore survives extension removal.

**What it does not contain:** visited URLs, hostnames, page titles. Only counters and the selected country. That is consistent with the "no logs of the sites you visit" claim.

**What it does disclose:** setup state, days installed, MB consumed, tab mode, plan, country, error profile.

There is no third-party analytics SDK, no remote script, no `eval`, no external CDN. The only non-product URLs in the bundle are `wxt.dev`, `react.dev`, and `json-schema.org` references in comments and error strings.

---

## 8. Local storage

Path: `~/Library/Application Support/Google/Chrome/Default/Local Extension Settings/<id>/`

Keys observed in the LevelDB log (`000003.log`):

```
deviceSession, selectedCountry, enabled, sessionIds, needsHumanCheck,
websiteSignIn, uninstallUsage, removalTally, setupSteps, onboarding,
consent, onboarding
```

`deviceSession` is stored **in plaintext**:

```json
{"accessToken":"eyJhbGciOiJFZDI1NTE5Iiwi…","accessTokenExpiresAt":"…",
 "account":null,"deviceId":"01xxxxxx-…","plan":"free",
 "refreshToken":"<REFRESH_TOKEN_REDACTED>"}
```

JWT: `alg: EdDSA (Ed25519)`, `kid: _QyeSJZJbSO9OFabYelOVu5urNpjLONMoCneSsQGB6M`, claims `iss: zoneblade`, `aud: zoneblade`, `sub: <deviceId>`, `acc: <account uuid|null>`, `plan`, TTL **900 s**.

> **Security note.** LevelDB is not encrypted by Chromium. Any process that can read the profile directory — or any other extension granted the same host permissions — obtains a renewable 15-minute session plus the long-lived `refreshToken`. This is standard for MV3 extensions but worth knowing before installing on a shared machine.

---

## 9. Token lifecycle — the critical constraint

```js
const hl = 6e4;                       // 60 s safety margin

async ensure(force) {
  const t = await this.store.getValue();
  if (!force && Date.parse(t.accessTokenExpiresAt) - this.now() > hl) return t;
  const r = this.now();
  const i = await this.api.refresh(t.refreshToken);
  if (i === "signed-out") throw …;    // 401
  if (i === "suspended")  throw …;    // 403
  return this.save(_l(i, r));
}

function _l(e, t) {                   // recompute expiry from JWT iat/exp
  const n = gl(e.accessToken);        // (exp - iat) * 1000
  return n === null ? e : { ...e, accessTokenExpiresAt: new Date(t + n).toISOString() };
}
```

Rules that matter for any integration:

1. Access token TTL is **900 s**.
2. `POST /devices/refresh` returns a **new `refreshToken` every time**. The old one is dead immediately (**single-use rotation**).
3. `_l()` replaces the whole session object, so `save()` persists the rotated refresh token atomically with the new access token.
4. Codes: `200` success · `401` signed-out (refresh token dead) · `403` account suspended.

Verified rotation:

```
POST /api/v1/devices/refresh  {"refreshToken":"<RT>"}  -> 200
{"deviceId":"01xxxxxx-…","accessToken":"eyJ…","accessTokenExpiresAt":"2026-12-30T20:12:28.000Z",
 "refreshToken":"<NEW>","plan":"free","account":null}
```

Two operational gotchas found the hard way:

- **Python has no CA bundle on macOS** for this interpreter → pass `certifi.where()` explicitly.
- **Cloudflare rejects the default Python `User-Agent` with 403** on `POST`. A Chrome UA header is mandatory or every call looks like `suspended`.

---

## 10. Using the gateway as an outbound

### 10.1 Sanaei / 3x-ui / x-ui panel fields

| Panel field | Value |
|---|---|
| Protocol | **HTTP** (not Socks, not VLESS) |
| Address | `de.gw.zoneblade.com` |
| Port | **443** |
| Username | the device **JWT** |
| Password | `country-DE` |
| TLS | **on** · SNI = same hostname · ALPN empty |
| UDP | **off** (HTTP outbound is TCP-only) |

Create one outbound per country. Do not pin the resolved IP — that destroys country selection.

### 10.2 Xray outbound JSON

```json
{
  "protocol": "http",
  "tag": "zb-DE",
  "settings": {
    "address": "de.gw.zoneblade.com",
    "port": 443,
    "user": "<DEVICE_TOKEN>",
    "pass": "country-DE"
  },
  "streamSettings": {
    "network": "tcp",
    "security": "tls",
    "tlsSettings": { "serverName": "de.gw.zoneblade.com" }
  }
}
```

### 10.3 sing-box outbound

```json
{
  "type": "http",
  "tag": "zb-DE",
  "server": "de.gw.zoneblade.com",
  "server_port": 443,
  "username": "<DEVICE_TOKEN>",
  "password": "country-DE",
  "tls": { "enabled": true, "server_name": "de.gw.zoneblade.com" }
}
```

### 10.4 Mihomo / Clash

```yaml
proxies:
  - name: "ZoneBlade DE"
    type: http
    server: de.gw.zoneblade.com
    port: 443
    username: "<DEVICE_TOKEN>"
    password: "country-DE"
    tls: true
    sni: de.gw.zoneblade.com
```

### 10.5 Mobile URI (v2rayNG / V2Box / Streisand / FoXray)

```
https://<DEVICE_TOKEN>:country-DE@de.gw.zoneblade.com:443#ZoneBlade-DE
```

### 10.6 curl verification

```bash
curl --proxy https://de.gw.zoneblade.com:443 \
     --proxy-user "<DEVICE_TOKEN>:country-DE" \
     https://ifconfig.me/ip
```

---

## 11. Live test results (2026-12-30, 23:27 local)

Config shape validated with `sing-box check` → **VALID**.
End-to-end through sing-box mixed inbound `127.0.0.1:18080` → `200`, exit `63.183.77.25` (DE).

| Country | Host | Exit IP observed | Round 1 | Round 2 |
|---|---|---|---|---|
| **DE** | `de.gw.zoneblade.com` | `63.183.77.25` (Frankfurt) | 200 / 5.4 s | **200 / 1.4 s** |
| **GB** | `gb.gw.zoneblade.com` | `13.135.234.250` (London) | 200 / 1.8 s | **200 / 1.2 s** |
| **AU** | `au.gw.zoneblade.com` | `13.140.73.21` (Sydney) | 200 / 4.4 s | **200 / 2.8 s** |
| **JP** | `jp.gw.zoneblade.com` | `57.180.173.49` (Tokyo) | 200 / 19.3 s | 200 / 11.2 s |
| US | `us.gw.zoneblade.com` | — | **000 / 35 s** | **000 / 40 s** |

`US` behaviour: TCP connects, TLS validates, auth is accepted, then `CONNECT` hangs until client timeout. Three attempts against two different target hosts (60 s max) — the upstream for `country-US` is not answering. This is a **gateway-side fault**, not a credential or config problem.

Health on all five gateways returns `200 {"status":"ok"}`, including US — so the daemon is up; only its upstream leg is broken.

---

## 12. Threat model & limitations

| Risk | Detail |
|---|---|
| **15-minute credential** | Any panel outbound dies within 15 min unless a refresher rotates it. |
| **Single-use refresh token** | Two concurrent consumers race and permanently sign the device out. One owner only. |
| **Single gateway IP** | All countries share `3.125.224.77`. One SNI-filtered block kills every country at once, and the pattern is trivially fingerprintable. |
| **No UDP** | Xray/sing-box `http` outbound is TCP-only. QUIC, UDP DNS, WebRTC media cannot traverse it. |
| **1 GB/month free** | `allowanceBytes: 1e9`. Not viable for a shared/multi-user panel. |
| **Domain age** | Product domain registered 2026-10-16 — no long-term service history. |
| **Cheap free tier hosts** | `au.free` runs on a Contabo VPS, not AWS; throughput and stability are visibly lower. |
| **Plaintext session at rest** | `refreshToken` sits unencrypted in Chromium LevelDB. |
| **Uninstall beacon** | Fires usage/error counters after removal. |

---

## 13. Reproducing this analysis

```bash
# 1. hostnames
dig +short us.gw.zoneblade.com de.gw.zoneblade.com zz.gw.zoneblade.com     # all 3.125.224.77
dig +short gb.free.zoneblade.com de.free.zoneblade.com                     # per-country EC2

# 2. TLS identity
openssl s_client -connect de.gw.zoneblade.com:443 -servername de.gw.zoneblade.com </dev/null \
  | openssl x509 -noout -subject -issuer -dates                            # CN=*.gw.zoneblade.com

# 3. health, unauthenticated
curl -s https://de.gw.zoneblade.com/health                                 # {"status":"ok"}
curl -s https://api.zoneblade.com/health                                   # {"status":"ok","service":"api"}

# 4. auth challenge shape
curl -sD- -x https://de.gw.zoneblade.com:443 https://example.com/ -o /dev/null | head -6
#   HTTP/1.1 407 Proxy Authentication Required
#   server: ProxyChain
#   proxy-authenticate: Basic realm="ProxyChain"

# 5. token extraction (read-only, from the local profile)
#    see vpn-extension-config-extraction skill §Pattern D

# 6. rotation
curl -s -X POST https://api.zoneblade.com/api/v1/devices/refresh \
  -H 'content-type: application/json' \
  -H 'user-agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36' \
  -d '{"refreshToken":"<RT>"}'
```

Helper scripts in this repository:

| File | Purpose |
|---|---|
| `register_device.py` | full puzzle → SHA-256 PoW → register flow |
| `zb_token_refresher.py` | rotates the token, rewrites `singbox.json` / `xray-outbounds.json` / `panel-credentials.txt` |
| `out/` | generated configs (gitignored — they contain credentials) |

---

## 14. Disclaimer

This document exists to describe a third-party extension's architecture and to document how its proxy endpoint can be reused in self-hosted tooling. Everything here was obtained from **the extension package on the local disk** and from **unauthenticated or self-owned credentials** against public endpoints. No authentication was bypassed, no third-party account was accessed, no traffic was intercepted.

Extracted credentials are **not** published. The `out/` directory is gitignored. If you fork this, keep it that way — a leaked `refreshToken` gives full access to someone's device session and quota.
