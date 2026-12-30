#!/usr/bin/env python3
"""Rotate a ZoneBlade device token and rewrite the outbound configs.

Every /devices/refresh returns a NEW refreshToken; the old one dies. So this
script must be the single owner of the token file — never share it.

    zb_token_refresher.py [--once] [--state PATH] [--out DIR]
"""
import argparse, json, os, ssl, sys, time, urllib.request, urllib.error

API = "https://api.zoneblade.com"
COUNTRIES = ["gb", "de", "us", "jp", "au"]
CA = __import__("certifi").where() if __import__("importlib.util", fromlist=["x"]).find_spec("certifi") else None


def post(path, body, timeout=20):
    req = urllib.request.Request(API + path, data=json.dumps(body).encode(), method="POST")
    req.add_header("content-type", "application/json")
    req.add_header("user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                         urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=CA)))
    try:
        with opener.open(req, timeout=timeout) as r:
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw or b"null")
        except ValueError:
            return e.code, {"detail": raw.decode("utf-8", "ignore")[:200]}


def refresh(rt):
    """-> (device_dict, None) on success, (None, reason) otherwise."""
    st, body = post("/api/v1/devices/refresh", {"refreshToken": rt})
    if st == 200 and body:
        return body, None
    if st == 401:
        return None, "signed-out"      # token dead, must re-register
    if st == 403:
        return None, "suspended"       # account banned
    return None, f"http-{st}"


def write_configs(dev, outdir):
    tok = dev["accessToken"]
    os.makedirs(outdir, exist_ok=True)
    ob = []
    for cc in COUNTRIES:
        host = f"{cc}.gw.zoneblade.com"
        ob.append({
            "type": "http", "tag": f"zb-{cc.upper()}",
            "server": host, "server_port": 443,
            "username": tok, "password": f"country-{cc.upper()}",
            "tls": {"enabled": True, "server_name": host},
        })
    sb = {
        "log": {"level": "warn"},
        "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 18080}],
        "outbounds": [{"type": "selector", "tag": "zb", "outbounds": [o["tag"] for o in ob], "default": ob[0]["tag"]}] + ob,
        "route": {"final": "zb", "rules": [{"ip_is_private": True, "outbound": "direct"}, {"action": "sniff"}]},
    }
    json.dump(sb, open(f"{outdir}/singbox.json", "w"), indent=2)

    xray = {"outbounds": [{
        "protocol": "http", "tag": f"zb-{cc.upper()}",
        "settings": {"address": f"{cc}.gw.zoneblade.com", "port": 443,
                     "user": tok, "pass": f"country-{cc.upper()}"},
        "streamSettings": {"network": "tcp", "security": "tls",
                           "tlsSettings": {"serverName": f"{cc}.gw.zoneblade.com"}},
    } for cc in COUNTRIES]}
    json.dump(xray, open(f"{outdir}/xray-outbounds.json", "w"), indent=2)

    with open(f"{outdir}/panel-credentials.txt", "w") as f:
        f.write("# Sanaei panel outbound credentials (HTTP proxy / TLS, port 443)\n")
        for cc in COUNTRIES:
            f.write(f"{cc.upper()}\tserver={cc}.gw.zoneblade.com\tport=443\t"
                    f"user={tok}\tpass=country-{cc.upper()}\tTLS=on\n")
    return outdir


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--state", default=os.path.expanduser("~/.hermes/zoneblade_token.json"))
    ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "out"))
    a = ap.parse_args()

    if not os.path.exists(a.state):
        sys.exit(f"no token state at {a.state} — run register_device.py or seed it with {{\"refreshToken\":\"...\"}}")
    st = json.load(open(a.state))

    while True:
        dev, err = refresh(st["refreshToken"])
        if err:
            sys.exit(f"refresh failed: {err} (refreshToken is single-use and 15-min bound)")
        json.dump(dev, open(a.state, "w"), indent=2)          # save the ROTATED token first
        print(f"[{time.strftime('%H:%M:%S')}] rotated, exp {dev.get('accessTokenExpiresAt')}", flush=True)
        write_configs(dev, a.out)
        if a.once:
            return
        time.sleep(480)                                        # 8 min < 15 min TTL


if __name__ == "__main__":
    main()
