# ZoneBlade VPN — Reverse Engineering & Outbound Integration

Full analysis: **[ZONEBLADE_FULL_ANALYSIS.md](ZONEBLADE_FULL_ANALYSIS.md)**

ZoneBlade (`fnaldommmkbploemllggnfgbhgdjnmbp`, v1.0.13, by Scoritz Limited UK) is an **HTTPS forward proxy**, not a VPN. Its gateway can be driven from any proxy-capable client.

## TL;DR

| | |
|---|---|
| Protocol | HTTP `CONNECT` over TLS |
| Host | `<cc>.gw.zoneblade.com` (e.g. `de.gw.zoneblade.com`) |
| Port | `443` |
| Username | device JWT (900 s TTL) |
| Password | `country-DE` |
| TLS | on, SNI = hostname |
| Live exits | **DE · GB · AU · JP** (US upstream down) |
| Free quota | 1 GB / month, 5 countries |

## Why it is fragile as a panel outbound

1. **900-second token.** Every `/devices/refresh` returns a **new single-use refresh token**. Two consumers = permanent sign-out.
2. **One IP for all countries** (`3.125.224.77`) — country is selected by SNI, so pinning the IP destroys routing and one block kills everything.
3. **TCP only.** No UDP/QUIC through an `http` outbound.
4. **1 GB/month** on the free plan.

## Scripts

```bash
python3 zb_token_refresher.py --once --state ~/.hermes/zoneblade_token.json --out ./out
# -> out/singbox.json, out/xray-outbounds.json, out/panel-credentials.txt
```

`register_device.py` implements the full puzzle → SHA-256 proof-of-work → register flow.

Run the refresher on a timer every ~8 minutes; the panel's `Username` field must be updated from `out/xray-outbounds.json` after each rotation.

## Verified 2026-12-30

`sing-box check` VALID · end-to-end tunnel through sing-box returns `200` · DE 1.4 s, GB 1.2 s, AU 2.8 s, JP 11 s · US hangs at `CONNECT`.

## Credentials

`out/` is gitignored. Never commit a `refreshToken` — it grants full access to a device session and quota.
