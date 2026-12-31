#!/usr/bin/env python3
"""
solvercf_manual.py v3.4 — SolverCF reg + login + key export + likemmo auto-OTP.
Menu gọn, nhóm theo mục đích.
"""

import os
import sys
import re
import json
import time
import random
import string
import hashlib
import urllib.request
import urllib.parse
import urllib.error
import http.cookiejar

BASE = "https://solvercf.com"
LIKIEMMO_URL = "https://likemmo.tech/api/v1/read-mail"
OUT_FILE = "solvercf_keys.jsonl"
KEYS_TXT = "solvercf_keys.txt"
CFG_FILE = "solvercf_manual_cfg.json"

UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
]

LOGIN_PATH = "/token/auth/login"
MIN_DELAY_REQ = 1.0
MIN_DELAY_ACC = 20.0

DEFAULTS = {
    "proxy": "",
    "min_delay_req": 1.5,
    "max_delay_req": 3.0,
    "min_delay_acc": 30.0,
    "max_delay_acc": 90.0,
    "pause_every": 10,
    "pause_seconds": 600,
    "likemmo_mode": "oauth",
    "likemmo_max_wait": 120,
    "likemmo_poll": 8,
}


def load_cfg():
    if os.path.exists(CFG_FILE):
        try:
            with open(CFG_FILE, "r", encoding="utf-8") as f:
                c = json.load(f)
            for k, v in DEFAULTS.items():
                c.setdefault(k, v)
            return c
        except Exception:
            pass
    return dict(DEFAULTS)


def save_cfg(cfg):
    if cfg.get("min_delay_req", 0) < MIN_DELAY_REQ:
        print("  [!] min_delay_req < %ss -> clamp" % MIN_DELAY_REQ)
        cfg["min_delay_req"] = MIN_DELAY_REQ
    if cfg.get("max_delay_req", 0) < cfg.get("min_delay_req", MIN_DELAY_REQ):
        cfg["max_delay_req"] = cfg["min_delay_req"] + 1.0
    if cfg.get("min_delay_acc", 0) < MIN_DELAY_ACC:
        print("  [!] min_delay_acc < %ss -> clamp" % MIN_DELAY_ACC)
        cfg["min_delay_acc"] = MIN_DELAY_ACC
    if cfg.get("max_delay_acc", 0) < cfg.get("min_delay_acc", MIN_DELAY_ACC):
        cfg["max_delay_acc"] = cfg["min_delay_acc"] + 30.0
    try:
        with open(CFG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2, ensure_ascii=False)
    except Exception as e:
        print("  [!] save_cfg:", e)


def make_password(n=16):
    a = string.ascii_letters + string.digits
    return "".join(random.choice(a) for _ in range(n))


def make_fullname():
    first = ["Alex", "John", "Sam", "Mike", "Chris", "David", "Tom", "Nick",
             "Ryan", "Jack", "Ben", "Dan", "Josh", "Matt", "Adam", "Luke"]
    last = ["Smith", "Johnson", "Williams", "Brown", "Jones", "Miller",
            "Davis", "Wilson", "Moore", "Taylor", "Anderson", "Thomas",
            "Jackson", "White", "Harris", "Martin"]
    return random.choice(first) + " " + random.choice(last)


def email_sid(email):
    return hashlib.md5(email.lower().encode("utf-8")).hexdigest()[:10]


def build_proxy_url(cfg, sid):
    base = (cfg.get("proxy") or "").strip()
    if not base:
        return None
    if "://" in base:
        u = urllib.parse.urlparse(base)
        user = u.username or ""
        pw = u.password or ""
        if sid and user:
            user = user + "-session-" + sid
        auth = ""
        if user:
            auth = urllib.parse.quote(user, safe="")
            if pw:
                auth += ":" + urllib.parse.quote(pw, safe="")
            auth += "@"
        return "http://%s%s:%s" % (auth, u.hostname, u.port)
    parts = base.split(":")
    if len(parts) == 4:
        host, port, user, pw = parts
        if sid:
            user = user + "-session-" + sid
        return "http://%s:%s@%s:%s" % (
            urllib.parse.quote(user, safe=""),
            urllib.parse.quote(pw, safe=""),
            host, port)
    if len(parts) == 2:
        return "http://%s:%s" % (parts[0], parts[1])
    return base


class Session(object):
    def __init__(self, proxy_url=None):
        self.jar = http.cookiejar.CookieJar()
        handlers = [urllib.request.HTTPCookieProcessor(self.jar)]
        if proxy_url:
            handlers.append(urllib.request.ProxyHandler(
                {"http": proxy_url, "https": proxy_url}))
        self.opener = urllib.request.build_opener(*handlers)
        self.csrf = None
        self.token = None
        self.ua = random.choice(UAS)

    def req(self, method, path, json_body=None, extra_headers=None):
        url = BASE + path
        h = {
            "User-Agent": self.ua,
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate",
            "Connection": "keep-alive",
            "Referer": BASE + "/",
            "Origin": BASE,
        }
        if self.csrf:
            h["x-csrf-token"] = self.csrf
        if self.token:
            h["Authorization"] = "Bearer " + self.token
        if extra_headers:
            h.update(extra_headers)
        body = None
        if json_body is not None:
            body = json.dumps(json_body).encode("utf-8")
            h["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=body, headers=h, method=method)
        try:
            resp = self.opener.open(req, timeout=30)
            raw = resp.read()
            try:
                if raw[:2] == b"\x1f\x8b":
                    import gzip as gz
                    raw = gz.decompress(raw)
            except Exception:
                pass
            return {"status": resp.status,
                    "body": raw.decode("utf-8", "replace"),
                    "url": resp.geturl()}
        except urllib.error.HTTPError as e:
            try:
                raw = e.read()
                if raw[:2] == b"\x1f\x8b":
                    import gzip as gz
                    raw = gz.decompress(raw)
                b = raw.decode("utf-8", "replace")
            except Exception:
                b = ""
            return {"status": e.code, "body": b, "url": url}
        except Exception as e:
            return {"status": 0, "body": repr(e), "url": url}


def rand_delay(cfg, kind="req"):
    if kind == "req":
        lo, hi = float(cfg["min_delay_req"]), float(cfg["max_delay_req"])
    else:
        lo, hi = float(cfg["min_delay_acc"]), float(cfg["max_delay_acc"])
    if hi <= 0:
        return
    d = random.uniform(lo, hi)
    print("    ... wait %.1fs" % d)
    time.sleep(d)


def deep_find_key(obj, depth=0):
    if depth > 6 or obj is None:
        return None
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = k.lower().replace("_", "")
            if kl in ("clientkey", "apikey") and isinstance(v, str) and len(v) >= 8:
                return v
        for v in obj.values():
            r = deep_find_key(v, depth + 1)
            if r:
                return r
    elif isinstance(obj, list):
        for v in obj:
            r = deep_find_key(v, depth + 1)
            if r:
                return r
    return None


def fmt_ts(ts):
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(ts)))
    except Exception:
        return str(ts)


def append_jsonl(path, obj):
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(obj, ensure_ascii=False) + "\n")
    except Exception as e:
        print("  [!] append_jsonl:", e)


def append_key_txt(rec):
    if rec.get("status") != "ok" or not rec.get("client_key"):
        return
    if rec.get("reused"):
        return
    try:
        exists = os.path.exists(KEYS_TXT)
        with open(KEYS_TXT, "a", encoding="utf-8") as f:
            if not exists:
                f.write("=== SolverCF Keys ===\n")
                f.write("Format: email | password | client_key\n")
                f.write("=" * 60 + "\n\n")
            f.write("email     : %s\n" % rec.get("email", ""))
            f.write("password  : %s\n" % rec.get("password", ""))
            f.write("client_key: %s\n" % rec.get("client_key", ""))
            if rec.get("full_name"):
                f.write("full_name : %s\n" % rec["full_name"])
            f.write("time      : %s\n" % fmt_ts(rec.get("ts", time.time())))
            f.write("-" * 60 + "\n\n")
    except Exception as e:
        print("  [!] append_key_txt:", e)


def export_all_keys():
    if not os.path.exists(OUT_FILE):
        print("  [!] chưa có %s" % OUT_FILE)
        return 0
    latest = {}
    total = 0
    with open(OUT_FILE, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                j = json.loads(line)
                total += 1
                em = (j.get("email") or "").lower()
                if not em:
                    continue
                if j.get("status") == "ok" and j.get("client_key"):
                    latest[em] = j
            except Exception:
                continue

    with open(KEYS_TXT, "w", encoding="utf-8") as f:
        f.write("=== SolverCF Keys ===\n")
        f.write("Total keys: %d (from %d records)\n" % (len(latest), total))
        f.write("=" * 60 + "\n\n")
        for i, em in enumerate(sorted(latest.keys()), 1):
            r = latest[em]
            f.write("[%d] %s\n" % (i, r.get("email", "")))
            f.write("    password  : %s\n" % r.get("password", ""))
            f.write("    client_key: %s\n" % r.get("client_key", ""))
            if r.get("full_name"):
                f.write("    full_name : %s\n" % r["full_name"])
            f.write("    time      : %s\n" % fmt_ts(r.get("ts", 0)))
            f.write("\n")
        f.write("=" * 60 + "\n")
        f.write("COMPACT (email:password:key)\n")
        f.write("=" * 60 + "\n")
        for em in sorted(latest.keys()):
            r = latest[em]
            f.write("%s:%s:%s\n" % (
                r.get("email", ""), r.get("password", ""), r.get("client_key", "")))

    print("  [+] exported %d keys -> %s" % (len(latest), KEYS_TXT))
    return len(latest)


def load_done_emails(path=OUT_FILE):
    done = set()
    if not os.path.exists(path):
        return done
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    j = json.loads(line)
                    if j.get("status") == "ok" and j.get("email"):
                        done.add(j["email"].lower())
                except Exception:
                    pass
    except Exception:
        pass
    return done


def find_existing_key(email):
    if not os.path.exists(OUT_FILE):
        return None
    em = email.lower()
    try:
        with open(OUT_FILE, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    j = json.loads(line)
                    if (j.get("email") or "").lower() == em and j.get("status") == "ok" and j.get("client_key"):
                        return j["client_key"]
                except Exception:
                    pass
    except Exception:
        pass
    return None


def extract_csrf(resp):
    try:
        j = json.loads(resp["body"])
        if isinstance(j, dict):
            for k in ("csrfToken", "csrf_token", "csrf", "_token", "token",
                      "xsrfToken", "xsrf_token"):
                v = j.get(k)
                if isinstance(v, str) and v:
                    return v
            for v in j.values():
                if isinstance(v, dict):
                    for kk, vv in v.items():
                        if "token" in kk.lower() and isinstance(vv, str) and vv:
                            return vv
    except Exception:
        pass
    return None


def extract_jwt(resp):
    try:
        j = json.loads(resp["body"])
        if isinstance(j, dict):
            for k in ("token", "accessToken", "access_token", "jwt"):
                v = j.get(k)
                if isinstance(v, str) and len(v) > 20:
                    return v
            for v in j.values():
                if isinstance(v, dict):
                    for kk, vv in v.items():
                        if kk.lower() in ("token", "accesstoken", "jwt") and isinstance(vv, str) and len(vv) > 20:
                            return vv
    except Exception:
        pass
    return None


def get_csrf(sess):
    r = sess.req("GET", "/token/csrf")
    if r["status"] != 200:
        return False, "csrf HTTP %s" % r["status"]
    sess.csrf = extract_csrf(r)
    if not sess.csrf:
        for c in sess.jar:
            if c.name.lower() in ("xsrf-token", "csrf_token", "csrftoken"):
                sess.csrf = c.value
                break
    if not sess.csrf:
        return False, "csrf no token"
    return True, sess.csrf[:24]


def fetch_key_from_dashboard(sess):
    r = sess.req("POST", "/token/dashboard/change-api-key", {})
    if r["status"] not in (200, 201):
        return None, "key HTTP %s body=%s" % (r["status"], r["body"][:150])
    try:
        j = json.loads(r["body"])
    except Exception:
        j = None
    key = deep_find_key(j) if j else None
    if not key:
        m = re.search(r'"[a-zA-Z_]*[Kk]ey[a-zA-Z_]*"\s*:\s*"([^"]+)"', r["body"])
        key = m.group(1) if m else None
    if not key:
        return None, "key not in response: %s" % r["body"][:150]
    return key, None


def try_login(sess, email, password):
    r = sess.req("POST", LOGIN_PATH, {"email": email, "password": password})
    if r["status"] in (200, 201):
        jwt = extract_jwt(r)
        if jwt:
            return jwt, LOGIN_PATH, r
    return None, LOGIN_PATH, r


# ============================================================================
# LIKIEMMO
# ============================================================================

def parse_likemmo_line(line):
    line = (line or "").strip()
    if not line:
        return None
    parts = line.split("|")
    if len(parts) < 4:
        return None
    return {
        "email": parts[0].strip(),
        "password": parts[1].strip(),
        "refresh_token": parts[2].strip(),
        "client_id": parts[3].strip(),
        "raw": line,
    }


def likemmo_read_mail(account_line, mode="oauth", timeout=60):
    body = json.dumps({"mode": mode, "accounts": [account_line]}).encode("utf-8")
    headers = {
        "User-Agent": random.choice(UAS),
        "Content-Type": "application/json",
        "Accept": "application/json",
    }
    req = urllib.request.Request(LIKIEMMO_URL, data=body, headers=headers, method="POST")
    try:
        resp = urllib.request.urlopen(req, timeout=timeout)
        raw = resp.read()
        try:
            if raw[:2] == b"\x1f\x8b":
                import gzip as gz
                raw = gz.decompress(raw)
        except Exception:
            pass
        return json.loads(raw.decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        try:
            return {"success": False, "error": "HTTP %s" % e.code,
                    "body": e.read().decode("utf-8", "replace")[:200]}
        except Exception:
            return {"success": False, "error": "HTTP %s" % e.code}
    except Exception as e:
        return {"success": False, "error": repr(e)}


def likemmo_snapshot(account_line, mode="oauth"):
    res = likemmo_read_mail(account_line, mode=mode)
    codes = set()
    if res.get("success"):
        for r in (res.get("results") or []):
            if r.get("code"):
                codes.add(str(r["code"]))
            for m in (r.get("messages") or []):
                ec = m.get("extractedCode") or {}
                if ec.get("code"):
                    codes.add(str(ec["code"]))
    return codes, res


def likemmo_wait_new_otp(account_line, skip_codes, mode="oauth",
                         max_wait=120, poll=8):
    t0 = time.time()
    attempt = 0
    while time.time() - t0 < max_wait:
        attempt += 1
        res = likemmo_read_mail(account_line, mode=mode)
        if res.get("success"):
            for r in (res.get("results") or []):
                code = r.get("code")
                if code and str(code) not in skip_codes:
                    return str(code), res
                for m in (r.get("messages") or []):
                    ec = m.get("extractedCode") or {}
                    c2 = ec.get("code")
                    if c2 and str(c2) not in skip_codes:
                        return str(c2), res
            st = "no new code"
            for r in (res.get("results") or []):
                st = r.get("status", "?")
                break
            print("    poll %d: status=%s (wait %ds)" % (attempt, st, poll))
        else:
            print("    poll %d: ERR %s" % (attempt, (res.get("error") or "")[:100]))
        time.sleep(poll)
    return None, None


# ============================================================================
# REGISTER FLOWS
# ============================================================================

def register_one(email, cfg, skip_done=True):
    email = email.strip()
    if not email or "@" not in email:
        return {"email": email, "status": "bad_email"}
    if skip_done and email.lower() in load_done_emails():
        print("  [skip] %s already done" % email)
        return {"email": email, "status": "skipped_done"}

    sid = email_sid(email)
    proxy = build_proxy_url(cfg, sid)

    print("\n  ============================================================")
    print("  EMAIL: %s" % email)
    print("  SID  : %s  PROXY: %s" % (sid, proxy.split("@")[-1] if proxy else "direct"))
    print("  ============================================================")

    sess = Session(proxy)

    print("  [1/5] GET /token/csrf")
    ok, tok = get_csrf(sess)
    print("        %s" % (("token: %s..." % tok) if ok else tok))
    if not ok:
        return {"email": email, "status": "csrf_fail", "detail": tok}

    rand_delay(cfg, "req")
    print("  [2/5] POST /token/auth/register/require-otp")
    r = sess.req("POST", "/token/auth/register/require-otp", {"email": email})
    print("        HTTP %s  %s" % (r["status"], r["body"][:150]))
    if r["status"] not in (200, 201):
        low = r["body"].lower()
        if "already" in low or "exist" in low:
            return {"email": email, "status": "email_exists", "detail": r["body"][:150]}
        if "limit" in low or "too many" in low:
            return {"email": email, "status": "rate_limited", "detail": r["body"][:150]}
        return {"email": email, "status": "require_otp_fail", "detail": r["body"][:150]}

    print("\n  " + "-" * 56)
    print("  OTP gửi tới: %s" % email)
    print("  Nhập OTP (6 số) hoặc 'q' để huỷ")
    print("  " + "-" * 56)

    password = make_password(16)
    fullname = make_fullname()

    while True:
        try:
            otp = input("  OTP: ").strip()
        except (EOFError, KeyboardInterrupt):
            return {"email": email, "status": "otp_cancelled"}
        if otp.lower() == "q":
            return {"email": email, "status": "otp_cancelled"}
        if not otp:
            continue
        if not otp.isdigit() or not (4 <= len(otp) <= 8):
            print("  [!] OTP phải là số 4-8 ký tự")
            continue

        print("  [4/5] POST /token/auth/register")
        payload = {
            "email": email, "otp": otp,
            "fullName": fullname,
            "password": password, "passwordConfirm": password,
        }
        r = sess.req("POST", "/token/auth/register", payload)
        print("        HTTP %s  %s" % (r["status"], r["body"][:200]))
        if r["status"] in (200, 201):
            low = r["body"].lower()
            if '"success":false' in low or '"ok":false' in low:
                print("  [!] server trả fail. Thử OTP khác.")
                continue
            jwt = extract_jwt(r)
            if jwt:
                sess.token = jwt
                print("        JWT saved: %s..." % jwt[:24])
            break
        else:
            low = r["body"].lower()
            if any(w in low for w in ("otp", "code", "invalid", "sai", "expire")):
                print("  [!] OTP sai/hết hạn. Nhập lại.")
                continue
            return {"email": email, "status": "register_fail",
                    "http": r["status"], "detail": r["body"][:200],
                    "password": password, "full_name": fullname}

    rand_delay(cfg, "req")

    print("  [5/5] POST /token/dashboard/change-api-key")
    key, err = fetch_key_from_dashboard(sess)
    if err:
        return {"email": email, "status": "key_fail",
                "detail": err,
                "password": password, "full_name": fullname,
                "jwt_present": bool(sess.token)}

    print("        KEY: %s..." % key[:32])
    return {
        "email": email, "password": password, "full_name": fullname,
        "client_key": key, "status": "ok", "ts": int(time.time()),
    }


def register_auto(account_line, cfg):
    parsed = parse_likemmo_line(account_line)
    if not parsed:
        return {"email": "", "status": "bad_line",
                "detail": "expected email|pass|refresh_token|client_id"}
    email = parsed["email"]

    if email.lower() in load_done_emails():
        print("  [skip] %s already done" % email)
        return {"email": email, "status": "skipped_done"}

    sid = email_sid(email)
    proxy = build_proxy_url(cfg, sid)
    mode = cfg.get("likemmo_mode", "oauth")
    max_wait = int(cfg.get("likemmo_max_wait", 120))
    poll = int(cfg.get("likemmo_poll", 8))

    print("\n  ============================================================")
    print("  AUTO: %s" % email)
    print("  SID : %s  PROXY: %s" % (sid, proxy.split("@")[-1] if proxy else "direct"))
    print("  mode: %s  max_wait=%ds poll=%ds" % (mode, max_wait, poll))
    print("  ============================================================")

    print("  [0/6] likemmo snapshot (check refresh_token)")
    skip_codes, snap_res = likemmo_snapshot(parsed["raw"], mode=mode)
    if snap_res.get("success"):
        print("        snapshot: %d old codes (account OK)" % len(skip_codes))
    else:
        err = (snap_res.get("error") or "")[:120]
        print("        [!] likemmo FAIL: %s" % err)
        return {"email": email, "status": "likemmo_fail",
                "detail": err, "raw_error": snap_res}

    sess = Session(proxy)

    print("  [1/6] GET /token/csrf")
    ok, tok = get_csrf(sess)
    print("        %s" % (("token: %s..." % tok) if ok else tok))
    if not ok:
        return {"email": email, "status": "csrf_fail", "detail": tok}

    rand_delay(cfg, "req")

    print("  [2/6] POST /token/auth/register/require-otp")
    r = sess.req("POST", "/token/auth/register/require-otp", {"email": email})
    print("        HTTP %s  %s" % (r["status"], r["body"][:150]))
    if r["status"] not in (200, 201):
        low = r["body"].lower()
        if "already" in low or "exist" in low:
            return {"email": email, "status": "email_exists", "detail": r["body"][:150]}
        if "limit" in low or "too many" in low:
            return {"email": email, "status": "rate_limited", "detail": r["body"][:150]}
        return {"email": email, "status": "require_otp_fail", "detail": r["body"][:150]}

    print("  [3/6] wait OTP via likemmo")
    otp, otp_res = likemmo_wait_new_otp(parsed["raw"], skip_codes, mode=mode,
                                         max_wait=max_wait, poll=poll)
    if not otp:
        return {"email": email, "status": "otp_timeout",
                "detail": "no new OTP in %ds" % max_wait}

    print("        OTP: %s" % otp)

    password = make_password(16)
    fullname = make_fullname()

    print("  [4/6] POST /token/auth/register")
    payload = {
        "email": email, "otp": otp,
        "fullName": fullname,
        "password": password, "passwordConfirm": password,
    }
    r = sess.req("POST", "/token/auth/register", payload)
    print("        HTTP %s  %s" % (r["status"], r["body"][:200]))
    if r["status"] not in (200, 201):
        return {"email": email, "status": "register_fail",
                "http": r["status"], "detail": r["body"][:200],
                "password": password, "full_name": fullname,
                "otp_used": otp}
    jwt = extract_jwt(r)
    if jwt:
        sess.token = jwt
        print("        JWT saved")

    rand_delay(cfg, "req")

    print("  [5/6] POST /token/dashboard/change-api-key")
    key, err = fetch_key_from_dashboard(sess)
    if err:
        return {"email": email, "status": "key_fail",
                "detail": err,
                "password": password, "full_name": fullname,
                "otp_used": otp}

    print("        KEY: %s..." % key[:32])
    return {
        "email": email, "password": password, "full_name": fullname,
        "client_key": key, "status": "ok", "ts": int(time.time()),
    }


def login_and_get_key(email, password, cfg, reuse=True):
    email = email.strip()
    password = password.strip()

    if reuse:
        existing = find_existing_key(email)
        if existing:
            print("\n  [reuse] %s đã có key: %s..." % (email, existing[:32]))
            return {"email": email, "password": password,
                    "client_key": existing, "status": "ok",
                    "reused": True, "ts": int(time.time())}

    sid = email_sid(email)
    proxy = build_proxy_url(cfg, sid)

    print("\n  ============================================================")
    print("  LOGIN: %s" % email)
    print("  SID  : %s  PROXY: %s" % (sid, proxy.split("@")[-1] if proxy else "direct"))
    print("  ============================================================")

    sess = Session(proxy)

    print("  [1/3] GET /token/csrf")
    ok, tok = get_csrf(sess)
    print("        %s" % (("token: %s..." % tok) if ok else tok))
    if not ok:
        return {"email": email, "status": "csrf_fail", "detail": tok}

    rand_delay(cfg, "req")

    print("  [2/3] POST %s" % LOGIN_PATH)
    jwt, path_used, r_login = try_login(sess, email, password)
    if not jwt:
        print("        HTTP %s  %s" % (r_login["status"], r_login["body"][:150]))
        return {"email": email, "status": "login_fail",
                "http": r_login["status"], "detail": r_login["body"][:150]}
    sess.token = jwt
    print("        JWT: %s..." % jwt[:24])

    rand_delay(cfg, "req")

    print("  [3/3] POST /token/dashboard/change-api-key")
    key, err = fetch_key_from_dashboard(sess)
    if err:
        return {"email": email, "status": "key_fail", "detail": err}

    print("        KEY: %s..." % key[:32])
    return {
        "email": email, "password": password,
        "client_key": key, "status": "ok", "ts": int(time.time()),
    }


def save_result(rec):
    append_jsonl(OUT_FILE, rec)
    append_key_txt(rec)


def show_keys_txt():
    if not os.path.exists(KEYS_TXT):
        print("  [!] chưa có %s. Chạy [9] trước." % KEYS_TXT)
        return
    with open(KEYS_TXT, "r", encoding="utf-8", errors="replace") as f:
        print(f.read())


# ============================================================================
# MENU
# ============================================================================

def menu():
    cfg = load_cfg()
    while True:
        px = (cfg["proxy"][:28] + "..") if cfg["proxy"] else "direct"
        print("\n╔══════════════════════════════════════════╗")
        print("║  SOLVERCF REG v3.4                       ║")
        print("║  proxy: %-33s ║" % px)
        print("║  delay: req %.0f-%.0fs  acc %.0f-%.0fs       ║" % (
            cfg["min_delay_req"], cfg["max_delay_req"],
            cfg["min_delay_acc"], cfg["max_delay_acc"]))
        print("╚══════════════════════════════════════════╝")
        print("")
        print("  REG (OTP tay)")
        print("    1   Reg 1 acc")
        print("    3   Reg batch — paste list")
        print("    4   Reg batch — file .txt")
        print("")
        print("  AUTO (likemmo · cần refresh_token)")
        print("   12   Auto reg 1 acc")
        print("   13   Auto batch — file")
        print("")
        print("  KEY")
        print("    2   Login acc cũ + lấy key")
        print("    5   Login batch (file email:pass)")
        print("    9   Export → solvercf_keys.txt")
        print("   10   Xem key")
        print("")
        print("  CFG")
        print("    6   Đổi proxy")
        print("    7   Anti-limit (delay/pause)")
        print("    8   Xem config đầy đủ")
        print("   14   Likemmo mode (oauth/graph)")
        print("")
        print("    0   Thoát")
        try:
            c = input("\n  > ").strip()
        except (EOFError, KeyboardInterrupt):
            break

        if c == "0":
            break
        elif c == "1":
            em = input("  Email: ").strip()
            if "@" in em:
                r = register_one(em, cfg)
                save_result(r)
                print("\n  Result:", json.dumps(r, ensure_ascii=False))
        elif c == "2":
            em = input("  Email: ").strip()
            pw = input("  Password: ").strip()
            if "@" in em and pw:
                r = login_and_get_key(em, pw, cfg)
                save_result(r)
                print("\n  Result:", json.dumps(r, ensure_ascii=False))
        elif c == "3":
            print("  Paste email list (Enter x2 để xong):")
            emails = []
            while True:
                try:
                    line = input("  ").strip()
                except (EOFError, KeyboardInterrupt):
                    break
                if not line:
                    if emails:
                        break
                    continue
                if "@" in line:
                    emails.append(line.split(":")[0].strip())
            for i, em in enumerate(emails, 1):
                print("\n  [%d/%d] %s" % (i, len(emails), em))
                r = register_one(em, cfg, skip_done=False)
                save_result(r)
                if i < len(emails):
                    if cfg["pause_every"] > 0 and i % cfg["pause_every"] == 0:
                        print("  [pause] %ds" % cfg["pause_seconds"])
                        time.sleep(cfg["pause_seconds"])
                    else:
                        rand_delay(cfg, "acc")
        elif c == "4":
            p = input("  File path: ").strip()
            if not os.path.exists(p):
                print("  [x] not found")
                continue
            emails = []
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if line and "@" in line and not line.startswith("#"):
                        emails.append(line.split(":")[0].strip())
            done = load_done_emails()
            todo = [e for e in emails if e.lower() not in done]
            print("  [+] %d total, %d done, %d todo" % (
                len(emails), len(emails) - len(todo), len(todo)))
            for i, em in enumerate(todo, 1):
                print("\n  [%d/%d] %s" % (i, len(todo), em))
                r = register_one(em, cfg, skip_done=False)
                save_result(r)
                if i < len(todo):
                    if cfg["pause_every"] > 0 and i % cfg["pause_every"] == 0:
                        print("  [pause] %ds" % cfg["pause_seconds"])
                        time.sleep(cfg["pause_seconds"])
                    else:
                        rand_delay(cfg, "acc")
        elif c == "5":
            p = input("  File combo (email:pass): ").strip()
            if not os.path.exists(p):
                print("  [x] not found")
                continue
            pairs = []
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#") or ":" not in line:
                        continue
                    em, pw = line.split(":", 1)
                    pairs.append((em.strip(), pw.strip()))
            for i, (em, pw) in enumerate(pairs, 1):
                print("\n  [%d/%d] %s" % (i, len(pairs), em))
                r = login_and_get_key(em, pw, cfg)
                save_result(r)
                if i < len(pairs):
                    if cfg["pause_every"] > 0 and i % cfg["pause_every"] == 0:
                        print("  [pause] %ds" % cfg["pause_seconds"])
                        time.sleep(cfg["pause_seconds"])
                    else:
                        rand_delay(cfg, "acc")
        elif c == "6":
            cfg["proxy"] = input("  proxy> ").strip()
            save_cfg(cfg)
        elif c == "7":
            for k, label in [
                ("min_delay_req", "min delay req (s)"),
                ("max_delay_req", "max delay req (s)"),
                ("min_delay_acc", "min delay acc (s)"),
                ("max_delay_acc", "max delay acc (s)"),
                ("pause_every", "pause every N acc"),
                ("pause_seconds", "pause duration (s)"),
            ]:
                cur = cfg[k]
                v = input("  %s [%s]: " % (label, cur)).strip()
                if not v:
                    continue
                try:
                    cfg[k] = int(v) if isinstance(cur, int) else float(v)
                except ValueError:
                    pass
            save_cfg(cfg)
        elif c == "8":
            print(json.dumps(cfg, indent=2, ensure_ascii=False))
        elif c == "9":
            export_all_keys()
        elif c == "10":
            show_keys_txt()
        elif c == "12":
            line = input("  likemmo line (email|pass|rt|cid): ").strip()
            if "|" in line:
                r = register_auto(line, cfg)
                save_result(r)
                print("\n  Result:", json.dumps(r, ensure_ascii=False))
        elif c == "13":
            p = input("  File path (mỗi dòng 1 likemmo line): ").strip()
            if not os.path.exists(p):
                print("  [x] not found")
                continue
            lines = []
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if line.count("|") >= 3:
                        lines.append(line)
            print("  [+] %d accounts" % len(lines))
            for i, ln in enumerate(lines, 1):
                print("\n  [%d/%d] %s" % (i, len(lines), ln.split("|")[0]))
                r = register_auto(ln, cfg)
                save_result(r)
                if i < len(lines):
                    if cfg["pause_every"] > 0 and i % cfg["pause_every"] == 0:
                        print("  [pause] %ds" % cfg["pause_seconds"])
                        time.sleep(cfg["pause_seconds"])
                    else:
                        rand_delay(cfg, "acc")
        elif c == "14":
            cur = cfg.get("likemmo_mode", "oauth")
            v = input("  mode oauth/graph [%s]: " % cur).strip().lower()
            if v in ("oauth", "graph"):
                cfg["likemmo_mode"] = v
                save_cfg(cfg)
                print("  [+] mode: %s" % v)



# ============================================================================
# TELEGRAM BOT LAYER  (giữ nguyên toàn bộ logic phía trên)
# ============================================================================

import threading
import traceback

REAL_TIME = time
REAL_SLEEP = REAL_TIME.sleep

_DATA_DIR = (os.environ.get("DATA_DIR") or "").strip()
if _DATA_DIR:
    try:
        os.makedirs(_DATA_DIR, exist_ok=True)
        os.chdir(_DATA_DIR)
    except Exception:
        pass

BOT_TOKEN = (os.environ.get("BOT_TOKEN") or "").strip()
if not BOT_TOKEN and os.path.exists("bot_token.txt"):
    try:
        with open("bot_token.txt", "r", encoding="utf-8") as _f:
            BOT_TOKEN = _f.read().strip()
    except Exception:
        BOT_TOKEN = ""

_STOP = {"flag": False}
_THREAD_STATE = threading.local()
CURRENT_JOB = {"chat": None, "thread": None}
PENDING = {}


class JobStopped(Exception):
    pass


class _TimeShim(object):
    def __getattr__(self, name):
        return getattr(REAL_TIME, name)

    def sleep(self, sec):
        try:
            sec = float(sec)
        except Exception:
            sec = 0
        end = REAL_TIME.time() + sec
        while True:
            if _STOP["flag"]:
                raise JobStopped()
            left = end - REAL_TIME.time()
            if left <= 0:
                break
            REAL_SLEEP(min(0.5, left))


time = _TimeShim()


def tg_call(method, params=None, timeout=40):
    url = "https://api.telegram.org/bot%s/%s" % (BOT_TOKEN, method)
    data = urllib.parse.urlencode(params or {}).encode("utf-8")
    req = urllib.request.Request(url, data=data)
    try:
        resp = urllib.request.urlopen(req, timeout=timeout)
        raw = resp.read()
        return json.loads(raw.decode("utf-8", "replace"))
    except Exception as e:
        return {"ok": False, "description": repr(e)}


def tg_send(chat_id, text):
    text = "" if text is None else str(text)
    if not text.strip():
        return
    for i in range(0, len(text), 3800):
        chunk = text[i:i + 3800]
        tg_call("sendMessage", {
            "chat_id": chat_id,
            "text": chunk,
            "disable_web_page_preview": "true",
        })
        if i + 3800 < len(text):
            REAL_SLEEP(0.25)


def tg_send_document(chat_id, path, caption=""):
    if not os.path.exists(path):
        return
    boundary = "----Zaka%08x" % int(REAL_TIME.time() * 1000 % 0xFFFFFFFF)
    parts = []
    parts.append(("--%s\r\nContent-Disposition: form-data; name=\"chat_id\"\r\n\r\n%s\r\n"
                  % (boundary, chat_id)).encode("utf-8"))
    if caption:
        parts.append(("--%s\r\nContent-Disposition: form-data; name=\"caption\"\r\n\r\n%s\r\n"
                      % (boundary, caption)).encode("utf-8"))
    fname = os.path.basename(path)
    try:
        with open(path, "rb") as fh:
            content = fh.read()
    except Exception:
        return
    parts.append(("--%s\r\nContent-Disposition: form-data; name=\"document\"; filename=\"%s\"\r\n"
                  "Content-Type: application/octet-stream\r\n\r\n"
                  % (boundary, fname)).encode("utf-8"))
    parts.append(content)
    parts.append(("\r\n--%s--\r\n" % boundary).encode("utf-8"))
    body = b"".join(parts)
    url = "https://api.telegram.org/bot%s/sendDocument" % BOT_TOKEN
    req = urllib.request.Request(url, data=body, headers={
        "Content-Type": "multipart/form-data; boundary=%s" % boundary})
    try:
        urllib.request.urlopen(req, timeout=120).read()
    except Exception as e:
        tg_send(chat_id, "[!] gửi file lỗi: %s" % e)


class Sink(object):
    def __init__(self, chat_id):
        self.chat_id = chat_id
        self.buf = []
        self.lock = threading.Lock()
        self.last = REAL_TIME.time()

    def write(self, s):
        out_text = ""
        with self.lock:
            self.buf.append(s)
            now = REAL_TIME.time()
            if now - self.last >= 1.5 or sum(len(x) for x in self.buf) > 3000:
                out_text = "".join(self.buf)
                self.buf = []
                self.last = now
        if out_text:
            tg_send(self.chat_id, out_text.rstrip("\n"))

    def flush(self):
        with self.lock:
            out_text = "".join(self.buf)
            self.buf = []
            self.last = REAL_TIME.time()
        if out_text:
            tg_send(self.chat_id, out_text.rstrip("\n"))


def _bot_print(*args, sep=" ", end="\n", file=None, flush=False):
    s = sep.join(str(a) for a in args) + ("" if end == "\n" else end)
    sink = getattr(_THREAD_STATE, "sink", None)
    if sink is not None:
        sink.write(s)
    else:
        try:
            sys.stdout.write(s)
            sys.stdout.flush()
        except Exception:
            pass


def _bot_input(prompt=""):
    sink = getattr(_THREAD_STATE, "sink", None)
    chat_id = CURRENT_JOB.get("chat")
    if chat_id is None:
        raise JobStopped()
    ev = threading.Event()
    pending = {"type": "otp", "event": ev, "value": None}
    PENDING[chat_id] = pending
    try:
        if sink is not None:
            sink.write("\n" + str(prompt).rstrip() + "\n")
            sink.flush()
        else:
            tg_send(chat_id, str(prompt))
        deadline = REAL_TIME.time() + 600
        while REAL_TIME.time() < deadline:
            if ev.wait(1.0):
                break
            if _STOP["flag"]:
                break
        if pending["value"] is not None:
            return pending["value"]
        raise JobStopped()
    finally:
        if PENDING.get(chat_id) is pending:
            PENDING.pop(chat_id, None)


print = _bot_print
input = _bot_input


def job_busy():
    t = CURRENT_JOB.get("thread")
    return bool(t and t.is_alive())


def start_job(chat_id, fn):
    if job_busy():
        tg_send(chat_id, "⏳ Đang có job chạy rồi. Đợi xong hoặc gõ /stop để dừng.")
        return
    _STOP["flag"] = False
    sink = Sink(chat_id)

    def runner():
        _THREAD_STATE.sink = sink
        CURRENT_JOB["chat"] = chat_id
        try:
            fn(sink)
        except JobStopped:
            sink.write("\n⏹ Đã dừng job.\n")
        except Exception:
            sink.write("\n[!] LỖI:\n" + traceback.format_exc()[-1200:] + "\n")
        finally:
            try:
                sink.flush()
            except Exception:
                pass
            _THREAD_STATE.sink = None
            CURRENT_JOB["chat"] = None

    t = threading.Thread(target=runner, daemon=True)
    CURRENT_JOB["thread"] = t
    t.start()


# ----------------------------------------------------------------------------
# PENDING INPUT
# ----------------------------------------------------------------------------

def ask_text(chat_id, prompt, handler):
    PENDING[chat_id] = {"type": "text", "handler": handler}
    tg_send(chat_id, prompt)


def ask_doc(chat_id, prompt, handler):
    PENDING[chat_id] = {"type": "doc", "handler": handler}
    tg_send(chat_id, prompt)


def download_tg_file(file_id, fname):
    r = tg_call("getFile", {"file_id": file_id}, timeout=60)
    if not r.get("ok"):
        return None
    fp = r.get("result", {}).get("file_path")
    if not fp:
        return None
    try:
        os.makedirs("tg_uploads", exist_ok=True)
    except Exception:
        pass
    safe = re.sub(r"[^\w.\-]", "_", fname or "upload.txt")
    dest = os.path.join("tg_uploads", "%d_%s" % (int(REAL_TIME.time()), safe))
    url = "https://api.telegram.org/file/bot%s/%s" % (BOT_TOKEN, fp)
    try:
        urllib.request.urlretrieve(url, dest)
    except Exception:
        return None
    return dest


# ----------------------------------------------------------------------------
# FLOWS (dùng đúng các hàm gốc)
# ----------------------------------------------------------------------------

def flow_reg_one(chat_id, email):
    cfg = load_cfg()

    def fn(sink):
        r = register_one(email, cfg)
        save_result(r)
        sink.write("\nResult: " + json.dumps(r, ensure_ascii=False) + "\n")
    start_job(chat_id, fn)


def flow_login_one(chat_id, em, pw):
    cfg = load_cfg()

    def fn(sink):
        r = login_and_get_key(em, pw, cfg)
        save_result(r)
        sink.write("\nResult: " + json.dumps(r, ensure_ascii=False) + "\n")
    start_job(chat_id, fn)


def flow_reg_paste(chat_id, text):
    cfg = load_cfg()
    emails = []
    for line in text.splitlines():
        line = line.strip()
        if line and "@" in line:
            emails.append(line.split(":")[0].strip())
    if not emails:
        ask_text(chat_id, "Không thấy email nào. Paste lại (mỗi dòng 1 email):", handle_paste_reg)
        return

    def fn(sink):
        for i, em in enumerate(emails, 1):
            sink.write("\n[%d/%d] %s\n" % (i, len(emails), em))
            r = register_one(em, cfg, skip_done=False)
            save_result(r)
            if i < len(emails):
                if cfg["pause_every"] > 0 and i % cfg["pause_every"] == 0:
                    sink.write("  [pause] %ds\n" % cfg["pause_seconds"])
                    time.sleep(cfg["pause_seconds"])
                else:
                    rand_delay(cfg, "acc")
    start_job(chat_id, fn)


def flow_reg_file(chat_id, path):
    cfg = load_cfg()
    emails = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if line and "@" in line and not line.startswith("#"):
                    emails.append(line.split(":")[0].strip())
    except Exception as e:
        tg_send(chat_id, "[x] đọc file lỗi: %s" % e)
        return
    done = load_done_emails()
    todo = [e for e in emails if e.lower() not in done]
    head = "[+] %d total, %d done, %d todo" % (
        len(emails), len(emails) - len(todo), len(todo))
    if not todo:
        tg_send(chat_id, head + "\nKhông còn acc nào cần chạy.")
        return

    def fn(sink):
        sink.write(head + "\n")
        for i, em in enumerate(todo, 1):
            sink.write("\n[%d/%d] %s\n" % (i, len(todo), em))
            r = register_one(em, cfg, skip_done=False)
            save_result(r)
            if i < len(todo):
                if cfg["pause_every"] > 0 and i % cfg["pause_every"] == 0:
                    sink.write("  [pause] %ds\n" % cfg["pause_seconds"])
                    time.sleep(cfg["pause_seconds"])
                else:
                    rand_delay(cfg, "acc")
    start_job(chat_id, fn)


def flow_login_file(chat_id, path):
    cfg = load_cfg()
    pairs = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or ":" not in line:
                    continue
                em, pw = line.split(":", 1)
                pairs.append((em.strip(), pw.strip()))
    except Exception as e:
        tg_send(chat_id, "[x] đọc file lỗi: %s" % e)
        return
    if not pairs:
        tg_send(chat_id, "File không có dòng email:pass nào.")
        return

    def fn(sink):
        sink.write("[+] %d acc\n" % len(pairs))
        for i, (em, pw) in enumerate(pairs, 1):
            sink.write("\n[%d/%d] %s\n" % (i, len(pairs), em))
            r = login_and_get_key(em, pw, cfg)
            save_result(r)
            if i < len(pairs):
                if cfg["pause_every"] > 0 and i % cfg["pause_every"] == 0:
                    sink.write("  [pause] %ds\n" % cfg["pause_seconds"])
                    time.sleep(cfg["pause_seconds"])
                else:
                    rand_delay(cfg, "acc")
    start_job(chat_id, fn)


def flow_auto_one(chat_id, line):
    cfg = load_cfg()

    def fn(sink):
        r = register_auto(line, cfg)
        save_result(r)
        sink.write("\nResult: " + json.dumps(r, ensure_ascii=False) + "\n")
    start_job(chat_id, fn)


def flow_auto_file(chat_id, path):
    cfg = load_cfg()
    lines = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                if line.count("|") >= 3:
                    lines.append(line)
    except Exception as e:
        tg_send(chat_id, "[x] đọc file lỗi: %s" % e)
        return
    if not lines:
        tg_send(chat_id, "File không có dòng likemmo hợp lệ (email|pass|rt|cid).")
        return

    def fn(sink):
        sink.write("[+] %d accounts\n" % len(lines))
        for i, ln in enumerate(lines, 1):
            sink.write("\n[%d/%d] %s\n" % (i, len(lines), ln.split("|")[0]))
            r = register_auto(ln, cfg)
            save_result(r)
            if i < len(lines):
                if cfg["pause_every"] > 0 and i % cfg["pause_every"] == 0:
                    sink.write("  [pause] %ds\n" % cfg["pause_seconds"])
                    time.sleep(cfg["pause_seconds"])
                else:
                    rand_delay(cfg, "acc")
    start_job(chat_id, fn)


def do_export(chat_id):
    if job_busy():
        tg_send(chat_id, "⏳ Đang có job chạy rồi. Đợi xong hoặc gõ /stop để dừng.")
        return

    def fn(sink):
        n = export_all_keys()
        sink.flush()
        if n:
            tg_send_document(chat_id, KEYS_TXT, caption="%d keys" % n)
    start_job(chat_id, fn)


def do_show_keys(chat_id):
    if not os.path.exists(KEYS_TXT):
        tg_send(chat_id, "Chưa có %s. Chạy Export (9) trước." % KEYS_TXT)
        return
    try:
        size = os.path.getsize(KEYS_TXT)
    except Exception:
        size = 0
    if size > 3500:
        tg_send_document(chat_id, KEYS_TXT)
        return
    try:
        with open(KEYS_TXT, "r", encoding="utf-8", errors="replace") as f:
            tg_send(chat_id, f.read())
    except Exception as e:
        tg_send(chat_id, "[!] đọc file lỗi: %s" % e)


# ----------------------------------------------------------------------------
# HANDLERS
# ----------------------------------------------------------------------------

def handle_email_reg1(chat_id, text):
    em = text.strip()
    if "@" not in em:
        ask_text(chat_id, "Email không hợp lệ. Nhập lại:", handle_email_reg1)
        return
    flow_reg_one(chat_id, em.split(":")[0].strip())


def handle_login1(chat_id, text):
    text = text.strip()
    if ":" in text:
        em, pw = text.split(":", 1)
    else:
        parts = text.split(None, 1)
        if len(parts) < 2:
            ask_text(chat_id, "Định dạng: email:password — gửi lại:", handle_login1)
            return
        em, pw = parts[0], parts[1]
    em, pw = em.strip(), pw.strip()
    if "@" not in em or not pw:
        ask_text(chat_id, "Định dạng: email:password — gửi lại:", handle_login1)
        return
    flow_login_one(chat_id, em, pw)


def handle_paste_reg(chat_id, text):
    flow_reg_paste(chat_id, text)


def handle_proxy(chat_id, text):
    cfg = load_cfg()
    cfg["proxy"] = text.strip()
    save_cfg(cfg)
    tg_send(chat_id, "✅ proxy đã lưu: %s" % (cfg["proxy"][:60] or "direct"))


def handle_delays(chat_id, text):
    cfg = load_cfg()
    parts = text.replace(",", " ").split()
    keys = ["min_delay_req", "max_delay_req", "min_delay_acc", "max_delay_acc",
            "pause_every", "pause_seconds"]
    if len(parts) < 6:
        ask_text(chat_id, "Cần đủ 6 số: min_req max_req min_acc max_acc pause_every pause_seconds\n"
                          "Ví dụ: 1.5 3 30 90 10 600", handle_delays)
        return
    for k, v in zip(keys, parts[:6]):
        try:
            cfg[k] = int(v) if isinstance(cfg[k], int) else float(v)
        except ValueError:
            pass
    save_cfg(cfg)
    tg_send(chat_id, "✅ delay đã lưu:\n" + json.dumps(cfg, indent=2, ensure_ascii=False))


def handle_auto1(chat_id, text):
    line = text.strip()
    if line.count("|") < 3:
        ask_text(chat_id, "Dòng likemmo phải có 4 phần: email|pass|refresh_token|client_id\nGửi lại:",
                 handle_auto1)
        return
    flow_auto_one(chat_id, line)


def handle_doc_reg(chat_id, path):
    flow_reg_file(chat_id, path)


def handle_doc_login(chat_id, path):
    flow_login_file(chat_id, path)


def handle_doc_auto(chat_id, path):
    flow_auto_file(chat_id, path)


def send_menu(chat_id):
    cfg = load_cfg()
    px = (cfg["proxy"][:28] + "..") if cfg["proxy"] else "direct"
    nkeys = 0
    if os.path.exists(KEYS_TXT):
        try:
            with open(KEYS_TXT, "r", encoding="utf-8", errors="replace") as f:
                for ln in f:
                    if ln.startswith("Total keys:"):
                        nkeys = ln.split(":")[1].split("(")[0].strip()
                        break
        except Exception:
            pass
    text = (
        "SOLVERCF REG v3.4 — bot\n"
        "proxy: %s\n"
        "delay: req %.0f-%.0fs | acc %.0f-%.0fs\n"
        "pause: %d acc / %ds\n"
        "likemmo: %s\n"
        "keys: %s\n\n"
        "Chọn mục bên dưới (hoặc gõ số 1-14):"
        % (px, cfg["min_delay_req"], cfg["max_delay_req"],
           cfg["min_delay_acc"], cfg["max_delay_acc"],
           cfg["pause_every"], cfg["pause_seconds"],
           cfg.get("likemmo_mode", "oauth"), nkeys or "0")
    )
    rows = [
        [("1 Reg 1 acc", "m:1"), ("2 Login lấy key", "m:2")],
        [("3 Reg batch (paste)", "m:3"), ("4 Reg batch (file)", "m:4")],
        [("5 Login batch (file)", "m:5"), ("12 Auto 1 acc", "m:12")],
        [("13 Auto batch (file)", "m:13")],
        [("9 Export key", "m:9"), ("10 Xem key", "m:10")],
        [("6 Đổi proxy", "m:6"), ("7 Anti-limit", "m:7")],
        [("8 Xem config", "m:8"), ("14 Likemmo mode", "m:14")],
        [("⏹ Dừng job", "stop")],
    ]
    kb = {"inline_keyboard": [[{"text": t, "callback_data": c} for t, c in row] for row in rows]}
    tg_call("sendMessage", {
        "chat_id": chat_id,
        "text": text,
        "reply_markup": json.dumps(kb),
    })


def handle_menu_choice(chat_id, code):
    if code == "1":
        ask_text(chat_id, "Nhập email cần reg (OTP sẽ nhập tay sau):", handle_email_reg1)
    elif code == "2":
        ask_text(chat_id, "Nhập email:password của acc cũ:", handle_login1)
    elif code == "3":
        ask_text(chat_id, "Paste danh sách email (mỗi dòng 1 email):", handle_paste_reg)
    elif code == "4":
        ask_doc(chat_id, "Gửi file .txt danh sách email:", handle_doc_reg)
    elif code == "5":
        ask_doc(chat_id, "Gửi file combo email:pass:", handle_doc_login)
    elif code == "6":
        ask_text(chat_id, "Nhập proxy (host:port:user:pass hoặc url; gửi '-' để bỏ proxy):", handle_proxy)
    elif code == "7":
        ask_text(chat_id, "Nhập 6 số: min_req max_req min_acc max_acc pause_every pause_seconds\n"
                          "Ví dụ: 1.5 3 30 90 10 600", handle_delays)
    elif code == "8":
        tg_send(chat_id, json.dumps(load_cfg(), indent=2, ensure_ascii=False))
    elif code == "9":
        do_export(chat_id)
    elif code == "10":
        do_show_keys(chat_id)
    elif code == "12":
        ask_text(chat_id, "Nhập dòng likemmo: email|pass|refresh_token|client_id", handle_auto1)
    elif code == "13":
        ask_doc(chat_id, "Gửi file .txt mỗi dòng 1 likemmo line (email|pass|rt|cid):", handle_doc_auto)
    elif code == "14":
        kb = [[{"text": "oauth", "callback_data": "mode:oauth"},
               {"text": "graph", "callback_data": "mode:graph"}]]
        tg_call("sendMessage", {
            "chat_id": chat_id,
            "text": "Chọn likemmo mode (hiện tại: %s):" % load_cfg().get("likemmo_mode", "oauth"),
            "reply_markup": json.dumps({"inline_keyboard": kb}),
        })


def do_stop(chat_id):
    _STOP["flag"] = True
    pend = PENDING.pop(chat_id, None)
    if pend and pend.get("type") == "otp":
        pend["value"] = "q"
        pend["event"].set()
    tg_send(chat_id, "⏹ Đã gửi lệnh dừng.")


def handle_text(chat_id, text):
    low = text.lower()
    if low in ("/start", "/menu", "/help"):
        send_menu(chat_id)
        return
    if low == "/stop":
        do_stop(chat_id)
        return
    pend = PENDING.get(chat_id)
    if pend and pend.get("type") == "otp":
        pend["value"] = text
        pend["event"].set()
        return
    if pend and pend.get("type") == "text":
        PENDING.pop(chat_id, None)
        pend["handler"](chat_id, text)
        return
    if pend and pend.get("type") == "doc":
        tg_send(chat_id, "Mình đang chờ file .txt — hãy gửi file (hoặc /stop để huỷ).")
        return
    if text in ("1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "12", "13", "14"):
        handle_menu_choice(chat_id, text)
        return
    send_menu(chat_id)


def handle_doc(chat_id, doc):
    pend = PENDING.get(chat_id)
    if not pend or pend.get("type") != "doc":
        tg_send(chat_id, "Không rõ file này dùng làm gì — gõ /start rồi chọn mục.")
        return
    PENDING.pop(chat_id, None)
    path = download_tg_file(doc.get("file_id"), doc.get("file_name"))
    if not path:
        ask_doc(chat_id, "Tải file thất bại, gửi lại giúp mình:", pend["handler"])
        return
    pend["handler"](chat_id, path)


def handle_update(upd):
    if "callback_query" in upd:
        cq = upd["callback_query"]
        msg = cq.get("message") or {}
        chat_id = (msg.get("chat") or {}).get("id")
        tg_call("answerCallbackQuery", {"callback_query_id": cq.get("id", "")})
        if chat_id is None:
            return
        data = cq.get("data") or ""
        if data.startswith("m:"):
            handle_menu_choice(chat_id, data[2:])
        elif data.startswith("mode:"):
            cfg = load_cfg()
            m = data.split(":", 1)[1]
            if m in ("oauth", "graph"):
                cfg["likemmo_mode"] = m
                save_cfg(cfg)
                tg_send(chat_id, "✅ likemmo_mode = %s" % m)
        elif data == "stop":
            do_stop(chat_id)
        return

    msg = upd.get("message") or {}
    chat = msg.get("chat") or {}
    chat_id = chat.get("id")
    if chat_id is None:
        return
    text = (msg.get("text") or "").strip()
    doc = msg.get("document")
    if text:
        handle_text(chat_id, text)
    elif doc:
        handle_doc(chat_id, doc)


def bot_main():
    if not BOT_TOKEN:
        sys.stderr.write("Thiếu BOT_TOKEN (đặt env BOT_TOKEN hoặc file bot_token.txt)\n")
        return
    me = tg_call("getMe")
    if not me.get("ok"):
        sys.stderr.write("getMe fail: %s\n" % me)
    else:
        sys.stdout.write("Bot online: @%s\n" % (me.get("result") or {}).get("username"))
        sys.stdout.flush()
    offset = 0
    while True:
        r = tg_call("getUpdates", {"timeout": 25, "offset": offset}, timeout=45)
        if not r.get("ok"):
            REAL_SLEEP(3)
            continue
        for upd in r.get("result", []):
            offset = upd.get("update_id", offset) + 1
            try:
                handle_update(upd)
            except Exception:
                traceback.print_exc()


if __name__ == "__main__":
    try:
        bot_main()
    except KeyboardInterrupt:
        pass
