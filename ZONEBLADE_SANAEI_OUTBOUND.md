# ZoneBlade → Sanaei Panel (3x-ui / x-ui) — Outbound Integration Doc

Extension: `fnaldommmkbploemllggnfgbhgdjnmbp` v1.0.13 · Publisher: **Scoritz Limited** (UK, 03426573)
Protocol: **HTTPS forward proxy (HTTP CONNECT over TLS)** — *not* WireGuard/Shadowsocks/VLESS.

---

## 1. عین چیزی که باید در پنل وارد شود

### مقادیر پایه

| فیلد پنل | مقدار |
|---|---|
| Protocol / نوع | **HTTP** (نه Socks، نه Vless) |
| Address / سرور | `<cc>.gw.zoneblade.com` — مثال: `de.gw.zoneblade.com` |
| Port / پورت | **443** |
| Username / نام کاربری | `<device access token>` = همان **JWT** دستگاه |
| Password / رمز | `country-DE` &nbsp;(+ اختیاری `;session-ab12cd9` و `;via-104.28.x.x`) |
| TLS / امنیت | **روشن (TLS)** — SNI = همان دامنه |
| Allow insecure | خاموش (گواهی Let's Encrypt معتبر است) |

> کشورها: `gb de us jp au` رایگان. `fr nl ca sg in br it es se ch kr hk tr ae za mx ar id th vn ph pk il ru ua pl` هم DNS دارند ولی روی پلن رایگان سرویس‌دهی نمی‌شوند (نیاز به premium).

### لیست هاست‌های خروج (verified DNS)

| کشور | رایگان (`*.free`) | گیت‌وی (`*.gw`) |
|---|---|---|
| GB | `gb.free.zoneblade.com` → 13.135.234.250 (AWS eu-west-2 London) | `gb.gw.zoneblade.com` |
| DE | `de.free.zoneblade.com` → 63.183.77.25 (AWS eu-central-1) | `de.gw.zoneblade.com` |
| US | `us.free.zoneblade.com` → 13.216.149.9 (AWS us-east-1) | `us.gw.zoneblade.com` |
| JP | `jp.free.zoneblade.com` → 57.180.173.49 (AWS ap-northeast-1) | `jp.gw.zoneblade.com` |
| AU | `au.free.zoneblade.com` → 13.140.73.21 (Contabo Sydney) | `au.gw.zoneblade.com` |

همه‌ی `*.gw.*` روی **یک IP مشترک** resolve می‌شوند: `3.125.224.77` (AWS EC2 eu-central-1 Frankfurt).
**مهم:** در بنر پنل برای هر کشور یک outbound جدا با هاست متفاوت بساز؛ اگر IP ثابت بگذاری، کشور از دست می‌رود چون انتخاب کشور با SNI انجام می‌شود نه با IP.

---

## 2. کانفیگ آماده Sing-box (تست‌شده با `sing-box check`)

```json
{
  "type": "http",
  "tag": "zoneblade-DE",
  "server": "de.gw.zoneblade.com",
  "server_port": 443,
  "username": "<DEVICE_TOKEN>",
  "password": "country-DE",
  "tls": { "enabled": true, "server_name": "de.gw.zoneblade.com" }
}
```

## 3. کانفیگ آماده Xray (برای پنل سنایی)

```json
{
  "protocol": "http",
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
  },
  "tag": "zoneblade-DE"
}
```

## 4. Mihomo / Clash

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

## 5. URI برای موبایل (v2rayNG / V2Box / Streisand)

```
https://<DEVICE_TOKEN>:country-DE@de.gw.zoneblade.com:443#ZoneBlade-DE
```

## 6. curl / تست سریع

```bash
curl -x https://de.gw.zoneblade.com:443 -U "<DEVICE_TOKEN>:country-DE" https://ifconfig.me/ip
```

---

## 7. هشدار حیاتی: توکن ۱۵ دقیقه‌ای است و می‌چرخد

از روی دی‌کامپایل:

- JWT با `alg: Ed25519`، `iss/aud: zoneblade`، `TTL = 900s`.
- `ensure()` در آدرس `chunks/_virtual_wxt-plugins-tTF0J-FC.js`: تا وقتی `expire - now > 60000ms` باشد توکن را همان می‌گیرد، وگرنه `POST /api/v1/devices/refresh` می‌زند.
- پاسخ refresh شامل **refreshToken جدید** است و `_l(e,t)` کل آبجکت را جایگزین می‌کند → **چرخش توکن در هر refresh**.
- پس یک توکن ثابت در بنر پنل حداکثر ۱۵ دقیقه کار می‌کند. برای پایداری باید یک رفرشر کنار پنل اجرا شود.

### مدار رفرش (verified)

```bash
curl -s -X POST https://api.zoneblade.com/api/v1/devices/refresh \
  -H 'content-type: application/json' \
  -d '{"refreshToken":"<RT>"}'
# 200 -> {deviceId, accessToken, accessTokenExpiresAt, refreshToken, plan, account}
# 401 -> "The refresh token is invalid or expired"  (signed-out)
# 403 -> suspended
```

`zb_token_refresher.py` در همین پوشه این کار را می‌کند و فایل کانفیگ را بازنویسی می‌کند.

---

## 8. ثبت دستگاه جدید (اگر توکن مرده باشد)

```bash
POST /api/v1/devices/puzzle            -> {challenge, bits}
   حل PoW: پیدا کن نونس n (base36) که sha256("<challenge>:<n>") >= bits صفر بیت پیشرو داشته باشد
POST /api/v1/devices  {label, humanToken:"puzzle:<challenge>:<nonce>"}  -> device + tokens
```
`register_device.py` این مدار را کامل پیاده کرده. **فعلاً گیت ۴۰۳ می‌دهد:** `"Too many new installs right now"` — محدودیت جهانی روزانه، نه IP. باید بعداً امتحان شود.

---

## 9. محدودیت‌های پلن (هاردکد در کلاینت)

```
free:    1 GB/ماه · 1 تب کشور · 3 site rule · کشورها GB DE US JP AU
premium: 15 GB/ماه · تب کشور نامحدود · همه کشورها
```

## 10. تله‌های عملی برای پنل سنایی

1. **HTTP outbound در Xray فقط TCP را عبور می‌دهد.** UDP (QUIC، DNS روی UDP، WebRTC) از این پروکسی رد نمی‌شود. برای کلاینت‌های پنل باید `udp: false` باشد یا QUIC بلاک شود.
2. **پورت 443 اجباری است.** روی پورت دیگر گیت‌وی جواب CONNECT نمی‌دهد.
3. **SNI را با آدرس برابر بگذار.** اگر `serverName` خالی بماند، گیت‌وی `*.gw.zoneblade.com` را تحویل نمی‌دهد.
4. **پسورد را دقیقاً `country-XX` بنویس** با حروف بزرگ کشور. `country-de` رد می‌شود.
5. `session-` اجباری نیست؛ بدون آن هم کار می‌کند (سشن پیش‌فرض). اگر `session-` بدهی، باید ۶ تا ۱۰ کاراکتر `[a-z0-9]` باشد.
6. **آی‌پی خروج واقعی روی همان هاست نیست.** `*.gw` فقط gateway است؛ خروج نهایی سمت سرور انتخاب می‌شود. برای geo-test از `https://zoneblade.com/ip` یا `ifconfig.me` استفاده کن.
7. **`au.free` روی Contabo است** (نه AWS) → پهنای باند و پایداری پایین‌تر.
8. چک سلامت: `GET https://<cc>.gw.zoneblade.com/health` → `{"status":"ok"}` (بدون auth).

---

## 11. معادل در پنل سنایی — گام به گام

1. `Xray Configs` → `Add Outbound` (یا در بخش `Outbounds` یک `http` سفارشی).
2. Protocol: `http` · Address: `de.gw.zoneblade.com` · Port: `443`.
3. Username: توکن JWT · Password: `country-DE`.
4. Security/TLS: `tls` · SNI: `de.gw.zoneblade.com` · ALPN: خالی.
5. برای هر کشور یک outbound تکرار کن (gb/us/jp/au).
6. در `Routing` اگر می‌خواهی چند کشور داشته باشی، با `balancer` یا rule روی دامنه مسیر بده — نه با تغییر IP.
7. توکن را هر ۱۰ دقیقه با `zb_token_refresher.py` تازه کن (cron).

---

## 12. نتیجه تست واقعی (2026-12-30)

| تست | نتیجه |
|---|---|
| `sing-box check` روی کانفیگ تولیدشده | **VALID** |
| اتصال TCP+TLS به `us.gw.zoneblade.com:443` | **موفق** (گواهی Let's Encrypt تأیید شد) |
| `GET /health` روی گیت‌وی | **200** `{"status":"ok"}` |
| CONNECT با توکن جعلی | گیت‌وی `authentication required` داد → مسیر و شکل auth **درست** است |
| CONNECT بدون creds | `407 Proxy Authentication Required`, `server: ProxyChain` |
| `POST /devices/refresh` با توکن‌های ذخیره‌شده | **401** — همه منقضی (آخرین: 2026-12-25 13:41) |
| `POST /devices/puzzle` (۴۰ بار، ۵ دقیقه) | **403** `"Too many new installs right now"` |

**جمع‌بندی:** فقط یک چیز کم است: **یک توکن زنده**. با اکستنشن فعال در کروم، توکن خودکار چرخانده و در LevelDB نوشته می‌شود. آن را با `--seed` بده یا بگذار رفرشر خودش ثبت کند.

---

## 13. خلاصه ریسک

- **پایدار نیست:** توکن ۱۵ دقیقه‌ای + چرخش refresh، بدون رفرشر خودکار outbound می‌میرد.
- **UDP ندارد:** فقط TCP.
- **تک‌IP برای همه کشورها:** یک IP می‌تواند به‌راحتی بلاک شود.
- **پلن رایگان ۱ گیگ در ماه** — برای پنل اشتراکی مناسب نیست.
- دامنه ۲ ماهه (ثبت 2026-10-16) — ریسک دوام سرویس.
