#!/usr/bin/env python3
"""ZoneBlade device registration: puzzle -> PoW -> register. Retries the gate."""
import hashlib, json, ssl, sys, time, urllib.request, urllib.error

CA = __import__("certifi").where() if __import__("importlib.util", fromlist=["x"]).find_spec("certifi") else None

API = "https://api.zoneblade.com"
UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"


def call(path, body=None, token=None, timeout=20):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(API + path, data=data, method="POST" if data is not None else "GET")
    req.add_header("content-type", "application/json")
    req.add_header("user-agent", UA)
    if token:
        req.add_header("authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw.decode("utf-8", "ignore")


def leading_zero_bits(digest: bytes) -> int:
    n = 0
    for b in digest:
        if b == 0:
            n += 8
        else:
            n += 8 - b.bit_length()
            break
    return n


def solve(challenge: str, bits: int) -> str:
    i = 0
    while True:
        cand = _b36(i)
        if leading_zero_bits(hashlib.sha256(f"{challenge}:{cand}".encode()).digest()) >= bits:
            return f"puzzle:{challenge}:{cand}"
        i += 1


def _b36(n: int) -> str:
    if n == 0:
        return "0"
    d = "0123456789abcdefghijklmnopqrstuvwxyz"
    out = ""
    while n:
        n, r = divmod(n, 36)
        out = d[r] + out
    return out


def main():
    label = sys.argv[1] if len(sys.argv) > 1 else "sanaei-outbound"
    for attempt in range(1, 41):
        st, pz = call("/api/v1/devices/puzzle", {})
        if st == 200 and pz and "challenge" in pz:
            print(f"[{attempt}] puzzle ok: bits={pz['bits']}", flush=True)
            t0 = time.time()
            ht = solve(pz["challenge"], pz["bits"])
            print(f"    solved in {time.time()-t0:.2f}s", flush=True)
            st2, dev = call("/api/v1/devices", {"label": label, "humanToken": ht})
            if st2 in (200, 201) and dev:
                print("REGISTERED", json.dumps({k: v for k, v in dev.items() if k != "accessToken"}))
                json.dump(dev, open("/tmp/zb_device.json", "w"), indent=2)
                return 0
            print(f"    register -> {st2} {dev}", flush=True)
        else:
            print(f"[{attempt}] puzzle -> {st} {(pz or {}).get('detail', pz) if isinstance(pz, dict) else pz}", flush=True)
        time.sleep(15)
    return 1


if __name__ == "__main__":
    sys.exit(main())
