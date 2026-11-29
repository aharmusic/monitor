#!/usr/bin/env python3
"""
Aharmonitor - uptime monitoring server (pure Python 3.9+, no pip packages needed).

Website (home / sign up / sign in / forgot password / dashboard / developer API keys / public status links),
Telegram bot, OTP emails through Gmail SMTP, and a checker that visits every monitor on its schedule.

Run:   python app.py        (listens on $PORT, default 8080)
Data:  SQLite file in $DATA_DIR (default ./data) - put a persistent volume there on your host.
"""
import os, sys, json, time, re, html, hmac, ssl, socket, hashlib, secrets, sqlite3, threading, smtplib, traceback
import urllib.request, urllib.parse, urllib.error
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from concurrent.futures import ThreadPoolExecutor
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

# ===================== CONFIG (environment variables) =====================
E = os.environ.get
PORT = int(E("PORT", "8080"))
DATA_DIR = E("DATA_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "data"))
BOT_TOKEN = E("BOT_TOKEN", "")
BOT_USERNAME = E("BOT_USERNAME", "aharmonitorbot")
SITE_URL = E("SITE_URL", "https://monitor.aharbot.qzz.io").rstrip("/")
GMAIL_USER = E("GMAIL_USER", "alremainder@gmail.com")
GMAIL_APP_PASSWORD = E("GMAIL_APP_PASSWORD", "").replace(" ", "")
MAIL_FROM = E("MAIL_FROM", "noreply@aharai.qzz.io")
SITE_NAME = "Aharmonitor"
MAX_MONITORS = int(E("MAX_MONITORS", "15"))
MAX_KEYS = 5
FAILS_BEFORE_DOWN = int(E("FAILS_BEFORE_DOWN", "2"))
TIMEOUT = int(E("CHECK_TIMEOUT", "10"))          # seconds per check
OTP_TTL = 600
SESSION_TTL = 60 * 60 * 24 * 30
TYPES = ["http", "keyword", "tcp", "dns", "domain", "heartbeat"]
INTERVALS = [1, 5, 10, 15, 30, 60]
PBKDF2_ITER = 120000
WORKERS = int(E("CHECK_WORKERS", "40"))           # checks that can run at the same time
WEB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
UA = "Mozilla/5.0 (compatible; Aharmonitor/1.0; +" + SITE_URL + ")"

def log(*a): print(time.strftime("%H:%M:%S"), *a, flush=True)

# ===================== STORAGE (SQLite key-value with expiry) =====================
os.makedirs(DATA_DIR, exist_ok=True)
DB = sqlite3.connect(os.path.join(DATA_DIR, "aharmonitor.db"), check_same_thread=False, isolation_level=None)
DB.execute("PRAGMA journal_mode=WAL"); DB.execute("PRAGMA synchronous=NORMAL")
DB.execute("CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT NOT NULL, exp REAL)")
DBL = threading.RLock()      # protects the sqlite connection
ULOCK = threading.RLock()    # protects read-modify-write of user records

def kget(k):
    with DBL:
        r = DB.execute("SELECT v, exp FROM kv WHERE k=?", (k,)).fetchone()
        if not r: return None
        if r[1] and r[1] < time.time():
            DB.execute("DELETE FROM kv WHERE k=?", (k,)); return None
        return r[0]
def kput(k, v, ttl=None):
    if not isinstance(v, str): v = json.dumps(v, separators=(",", ":"))
    with DBL: DB.execute("INSERT OR REPLACE INTO kv(k,v,exp) VALUES(?,?,?)", (k, v, time.time() + ttl if ttl else None))
def kdel(k):
    with DBL: DB.execute("DELETE FROM kv WHERE k=?", (k,))
def jget(k):
    v = kget(k)
    try: return json.loads(v) if v is not None else None
    except Exception: return None
def purge():
    with DBL: DB.execute("DELETE FROM kv WHERE exp IS NOT NULL AND exp < ?", (time.time(),))

# ===================== HELPERS =====================
def rand(n): return secrets.token_hex(n)
def sha256(s): return hashlib.sha256(s.encode()).hexdigest()
def esc(s): return html.escape(str(s if s is not None else ""), quote=False)
def plain(s): return html.unescape(re.sub(r"<[^>]+>", "", str(s)))
def now_ms(): return int(time.time() * 1000)
def dur(ms):
    s = max(0, int(ms // 1000)); d, h, m = s // 86400, s % 86400 // 3600, s % 3600 // 60
    return f"{d}d {h}h" if d else f"{h}h {m}m" if h else f"{m}m"
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$")
norm_email = lambda e: str(e or "").strip().lower()
def safe_eq(a, b): return hmac.compare_digest(str(a).encode(), str(b).encode())

def make_ph(pw):
    salt = rand(16)
    return f"{PBKDF2_ITER}:{salt}:{hashlib.pbkdf2_hmac('sha256', pw.encode(), salt.encode(), PBKDF2_ITER).hex()}"
def verify_pw(pw, ph):
    try: it, salt, h = str(ph).split(":")
    except ValueError: return False
    return safe_eq(hashlib.pbkdf2_hmac("sha256", pw.encode(), salt.encode(), int(it)).hex(), h)

def limit(key, mx, ttl):
    n = int(kget(key) or 0)
    if n >= mx: return False
    kput(key, str(n + 1), ttl); return True

# ===================== EMAIL (Gmail SMTP) =====================
def mail_html(title, lead, code=None, foot=""):
    box = (f'<div style="margin:28px 0;text-align:center"><div style="display:inline-block;padding:16px 28px;border-radius:14px;background:#eef3ff;border:1px solid #d3e0ff;font:700 36px/1 Consolas,\'SFMono-Regular\',monospace;letter-spacing:12px;color:#1e3a8a">{code}</div></div>') if code else ""
    return f'''<!doctype html><html><body style="margin:0;background:#f1f4fb;padding:28px 12px;font-family:'Segoe UI',Arial,sans-serif">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center">
<table role="presentation" width="540" cellpadding="0" cellspacing="0" style="max-width:540px;width:100%;background:#ffffff;border-radius:18px;overflow:hidden;border:1px solid #e1e7f5">
<tr><td style="background:#2848d8;background-image:linear-gradient(135deg,#2563eb,#7c3aed);padding:28px 30px;color:#ffffff">
<div style="font-size:23px;font-weight:700">&#127760; {SITE_NAME}</div>
<div style="font-size:13px;opacity:.85;margin-top:4px">Uptime monitoring that never sleeps</div></td></tr>
<tr><td style="padding:32px 30px 26px;color:#1b2030">
<h2 style="margin:0 0 12px;font-size:21px;color:#111936">{title}</h2>
<p style="margin:0;font-size:15px;line-height:1.65;color:#48526f">{lead}</p>{box}
<p style="margin:0;font-size:13px;line-height:1.65;color:#7b849d">{foot}</p></td></tr>
<tr><td style="padding:18px 30px;background:#f7f9fd;color:#9aa2ba;font-size:12px;text-align:center;border-top:1px solid #edf0f8">
&copy; {time.strftime("%Y")} {SITE_NAME} &middot; This is an automated message, please don't reply.</td></tr>
</table></td></tr></table></body></html>'''

def otp_email(purpose, code):
    t = {"signup": ("Verify your email", "Welcome aboard! Enter this code to finish creating your account."),
         "login": ("Your sign-in code", "Use this one-time code to sign in to your account."),
         "reset": ("Reset your password", "Use this code to choose a new password for your account.")}[purpose]
    foot = "This code expires in 10 minutes. If you didn't request it, you can safely ignore this email - nobody can access your account without it."
    return {"subject": f"{code} is your {SITE_NAME} code", "html": mail_html(t[0], t[1], code, foot),
            "text": f"{t[0]}\n\n{t[1]}\n\nYour code: {code}\n\n{foot}"}

def send_mail(to, subject, html_body, text):
    if not GMAIL_APP_PASSWORD:
        log(f"[MAIL DISABLED - set GMAIL_APP_PASSWORD] to={to} subject={subject}\n{text}")
        return
    m = EmailMessage()
    m["From"] = f"{SITE_NAME} <{MAIL_FROM}>"; m["Reply-To"] = m["From"]; m["To"] = to
    m["Subject"] = subject; m["Date"] = formatdate(localtime=False)
    m["Message-ID"] = make_msgid(domain=MAIL_FROM.split("@")[1]); m["Auto-Submitted"] = "auto-generated"
    m.set_content(text); m.add_alternative(html_body, subtype="html")
    with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=20, context=ssl.create_default_context()) as s:
        s.login(GMAIL_USER, GMAIL_APP_PASSWORD)
        s.send_message(m, from_addr=GMAIL_USER, to_addrs=[to])

# ===================== TELEGRAM =====================
def tg(method, body, timeout=15):
    if not BOT_TOKEN: return {}
    try:
        req = urllib.request.Request(f"https://api.telegram.org/bot{BOT_TOKEN}/{method}", data=json.dumps(body).encode(),
                                     headers={"content-type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as r: return json.loads(r.read())
    except urllib.error.HTTPError as e:
        try: return json.loads(e.read())
        except Exception: return {}
    except Exception as e:
        log("telegram error:", e); return {}
def tsend(chat, text): return tg("sendMessage", {"chat_id": chat, "text": text, "parse_mode": "HTML", "disable_web_page_preview": True})
def dot(m): return "⏸" if m.get("paused") else "🟢" if m.get("up") is True else "🔴" if m.get("up") is False else "🟡"

HELP = f"""<b>🌐 {SITE_NAME}</b>
Monitor websites, ports, DNS, domains and cron jobs.

/add &lt;url&gt; - monitor a website
/list - your monitors
/status - check everything now
/remove &lt;n&gt; · /pause &lt;n&gt; · /resume &lt;n&gt;

Full dashboard with every monitor type and the API:
{SITE_URL}"""

def handle_update(up):
    msg = up.get("message") or {}
    text = msg.get("text")
    if not text or (msg.get("chat") or {}).get("type") != "private": return
    chat = str(msg["chat"]["id"]); parts = text.strip().split(None, 1)
    cmd = parts[0].lower().split("@")[0]; arg = parts[1].strip() if len(parts) > 1 else ""

    if cmd == "/start" and re.fullmatch(r"[a-f0-9]{16}", arg):
        with ULOCK:
            uid = kget("lnk:" + arg); u = uid and jget("u:" + uid)
            if not u: return tsend(chat, "⚠️ This link expired. Create a new one in your dashboard → Settings.")
            kdel("lnk:" + arg)
            old = kget("tg:" + chat)
            if old and old != uid:
                o = jget("u:" + old)
                if o: o["tg"] = None; o["tgUser"] = None; kput("u:" + old, o)
            if u.get("tg") and u["tg"] != chat: kdel("tg:" + u["tg"])
            u["tg"] = chat; u["tgUser"] = ((msg.get("from") or {}).get("username") or "").lower()
            kput("tg:" + chat, uid)
            if u["tgUser"]: kput("tgun:" + u["tgUser"], uid)
            kput("u:" + uid, u)
        return tsend(chat, f"✅ Telegram connected to <b>{esc(u['email'])}</b>.\nYou'll get alerts here and can use /list, /status and /add.")

    uid = kget("tg:" + chat); u0 = uid and jget("u:" + uid)
    if not u0:
        return tsend(chat, f"👋 Welcome to <b>{SITE_NAME}</b>!\n\nTo connect this chat to your account: sign in at {SITE_URL}, open <b>Settings → Connect Telegram</b> and press the button.\n\nYour Telegram ID: <code>{chat}</code>")
    try: n = int(arg.split()[0]) - 1
    except Exception: n = -1

    if cmd in ("/start", "/help"): return tsend(chat, HELP)
    if cmd == "/list":
        if not u0["monitors"]: return tsend(chat, "No monitors yet. Use /add example.com")
        return tsend(chat, "<b>Your monitors</b>\n" + "\n".join(f"{i+1}. {dot(m)} {esc(m['name'])} <i>({m['type']})</i>" for i, m in enumerate(u0["monitors"])))
    if cmd == "/status":
        lst = [m for m in u0["monitors"] if not m.get("paused")][:10]
        if not lst: return tsend(chat, "Nothing to check. Use /add example.com")
        with ThreadPoolExecutor(len(lst)) as ex: res = list(ex.map(run_check, lst))
        return tsend(chat, "<b>Status</b>\n" + "\n".join(f"{'🟢' if r['ok'] else '🔴'} {esc(m['name'])}\n    {esc(r['msg'])}{' · ' + str(r['ms']) + ' ms' if r.get('ms') else ''}" for m, r in zip(lst, res)))
    if cmd == "/add":
        if len(u0["monitors"]) >= MAX_MONITORS: return tsend(chat, f"Limit reached ({MAX_MONITORS}).")
        m, err = build_monitor({"type": "http", "target": arg})
        if err: return tsend(chat, "Usage: /add example.com")
        res = run_check(m); apply(m, res, now_ms())
        with ULOCK:
            u = jget("u:" + uid); u["monitors"].append(m); kput("u:" + uid, u)
        return tsend(chat, f"Added <b>{esc(m['name'])}</b>\n{'✅' if res['ok'] else '⚠️'} {esc(res['msg'])}\nMore monitor types in the dashboard:\n{SITE_URL}")
    if cmd in ("/remove", "/pause", "/resume"):
        with ULOCK:
            u = jget("u:" + uid)
            if not (0 <= n < len(u["monitors"])): return tsend(chat, "Not found. See /list")
            m = u["monitors"][n]
            if cmd == "/remove": u["monitors"].pop(n); cleanup(m)
            else: m["paused"] = cmd == "/pause"
            kput("u:" + uid, u)
        return tsend(chat, f"{'🗑 Removed' if cmd == '/remove' else '⏸ Paused' if cmd == '/pause' else '▶️ Resumed'} <b>{esc(m['name'])}</b>")
    if cmd.startswith("/"): return tsend(chat, "Unknown command. Try /help")

def tg_poll():
    if not BOT_TOKEN: log("BOT_TOKEN not set - Telegram bot disabled"); return
    tg("deleteWebhook", {})
    tg("setMyCommands", {"commands": [{"command": c, "description": d} for c, d in [
        ("add", "Add a website: /add example.com"), ("list", "List monitors"), ("status", "Check everything now"),
        ("remove", "Remove: /remove 1"), ("pause", "Pause: /pause 1"), ("resume", "Resume: /resume 1"), ("help", "Help")]]})
    log("Telegram bot polling started")
    offset = 0
    while True:
        r = tg("getUpdates", {"offset": offset, "timeout": 25, "allowed_updates": ["message"]}, timeout=40)
        if not r.get("ok"): time.sleep(5); continue
        for up in r.get("result", []):
            offset = up["update_id"] + 1
            threading.Thread(target=lambda u=up: safe(handle_update, u), daemon=True).start()

def safe(fn, *a):
    try: return fn(*a)
    except Exception: log("ERROR in", getattr(fn, "__name__", fn), traceback.format_exc())

def notify_user(u, text):
    n = u.get("notify") or {}
    if u.get("tg") and n.get("tg") is not False: safe(tsend, u["tg"], text)
    if u.get("email") and n.get("email") is not False:
        lines = text.split("\n"); title = plain(lines[0])
        safe(send_mail, u["email"], f"{SITE_NAME}: {title}",
             mail_html(esc(title), "<br>".join(lines[1:]) or "&nbsp;", None, "You can change alert preferences in your dashboard → Settings."), plain(text))

# ===================== MONITORS =====================
def normalize_url(s):
    s = str(s or "").strip()
    if not s: return None
    if not re.match(r"^https?://", s, re.I): s = "https://" + s
    try:
        u = urllib.parse.urlparse(s)
        return s if u.hostname and "." in u.hostname else None
    except Exception: return None
def valid_host(h): return len(h) <= 253 and re.fullmatch(r"[a-z0-9]([a-z0-9.-]*[a-z0-9])?", h, re.I) is not None

def build_monitor(b):
    t = str(b.get("type") or "")
    if t not in TYPES: return None, "Invalid monitor type"
    now = now_ms()
    m = {"id": rand(8), "type": t, "paused": False, "up": None, "fails": 0, "since": now, "created": now, "events": []}
    try: iv = int(b.get("interval"))
    except Exception: iv = 5
    m["interval"] = iv if iv in INTERVALS else 5
    if t in ("http", "keyword"):
        u = normalize_url(b.get("target"))
        if not u: return None, "Enter a valid URL"
        m["target"] = u; m["method"] = "HEAD" if b.get("method") == "HEAD" and t == "http" else "GET"
        if b.get("expect"):
            e = re.sub(r"\s", "", str(b["expect"]))
            if not re.fullmatch(r"\d{3}(-\d{3})?(,\d{3}(-\d{3})?)*", e): return None, "Expected status like 200-299,301"
            m["expect"] = e
        try:
            mx = float(b.get("maxMs") or 0)
            if mx > 0: m["maxMs"] = int(min(mx, 60000))
        except Exception: pass
        if t == "keyword":
            k = str(b.get("keyword") or "")[:200]
            if not k: return None, "Keyword is required"
            m["keyword"] = k; m["mode"] = "absent" if b.get("mode") == "absent" else "contains"
    elif t == "heartbeat":
        m["token"] = rand(12); m["target"] = "heartbeat"
    else:
        h = re.sub(r"^https?://", "", str(b.get("target") or "").strip(), flags=re.I).split("/")[0].lower()
        if not valid_host(h): return None, "Enter a valid hostname"
        m["target"] = h
        if t == "tcp":
            try: port = int(b.get("port"))
            except Exception: port = 0
            if not 1 <= port <= 65535: return None, "Port must be 1-65535"
            m["port"] = port
        if t == "dns":
            m["dnsType"] = b.get("dnsType") if b.get("dnsType") in ("A", "AAAA", "MX", "TXT", "CNAME", "NS") else "A"
            if b.get("dnsExpect"): m["dnsExpect"] = str(b["dnsExpect"])[:200]
        if t == "domain":
            try: dw = int(b.get("daysWarn") or 0)
            except Exception: dw = 0
            m["daysWarn"] = min(dw, 365) if dw > 0 else 14
    nm = str(b.get("name") or "").strip()[:60]
    m["name"] = nm or ("Heartbeat" if t == "heartbeat" else re.sub(r"^https?://", "", m["target"]).rstrip("/"))
    return m, None

def cleanup(m):
    if m.get("pub"): kdel("pub:" + m["pub"])
    if m["type"] == "heartbeat": kdel("hb:" + m["token"]); kdel("hbt:" + m["token"])

# ===================== CHECKS =====================
def status_ok(s, exp):
    for p in (exp or "200-399").split(","):
        a = p.split("-")
        if len(a) == 2:
            if int(a[0]) <= s <= int(a[1]): return True
        elif s == int(a[0]): return True
    return False

class NoCache(urllib.request.HTTPRedirectHandler): pass
OPENER = urllib.request.build_opener(NoCache)

def chk_http(m):
    """Really opens the page: fresh connection, no cache, follows redirects, reads the body."""
    t0 = time.time()
    req = urllib.request.Request(m["target"], method=m.get("method", "GET"), headers={
        "User-Agent": UA, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8", "Cache-Control": "no-cache, no-store",
        "Pragma": "no-cache", "Connection": "close"})
    body = b""
    try:
        with OPENER.open(req, timeout=TIMEOUT) as r:
            status = r.status
            if req.get_method() != "HEAD": body = r.read(1_000_000 if m["type"] == "keyword" else 262144)
    except urllib.error.HTTPError as e:
        status = e.code
        try:
            if m["type"] == "keyword": body = e.read(1_000_000)
        except Exception: pass
    ms = int((time.time() - t0) * 1000)
    if not status_ok(status, m.get("expect")): return {"ok": False, "status": status, "ms": ms, "msg": f"HTTP {status}"}
    if m["type"] == "keyword":
        has = m["keyword"] in body.decode("utf-8", "ignore")
        if has if m.get("mode") == "absent" else not has:
            return {"ok": False, "status": status, "ms": ms, "msg": "Unwanted text found on page" if m.get("mode") == "absent" else "Keyword not found on page"}
    if m.get("maxMs") and ms > m["maxMs"]:
        return {"ok": False, "status": status, "ms": ms, "msg": f"Slow response: {ms} ms (limit {m['maxMs']} ms)"}
    return {"ok": True, "status": status, "ms": ms, "msg": f"HTTP {status}"}

def chk_tcp(m):
    t0 = time.time()
    try:
        with socket.create_connection((m["target"], m["port"]), timeout=TIMEOUT): pass
        return {"ok": True, "ms": int((time.time() - t0) * 1000), "msg": f"Port {m['port']} is open"}
    except Exception as e:
        return {"ok": False, "ms": int((time.time() - t0) * 1000), "msg": f"Port {m['port']} unreachable: {e}"[:140]}

def http_json(url, accept):
    with OPENER.open(urllib.request.Request(url, headers={"accept": accept, "User-Agent": UA}), timeout=TIMEOUT) as r:
        return json.loads(r.read())

def chk_dns(m):
    t0 = time.time(); typ = m.get("dnsType", "A")
    d = http_json(f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(m['target'])}&type={typ}", "application/dns-json")
    ans = [str(a.get("data")) for a in d.get("Answer", [])]; ms = int((time.time() - t0) * 1000)
    if not ans: return {"ok": False, "ms": ms, "msg": f"No {typ} records found"}
    if m.get("dnsExpect") and not any(m["dnsExpect"] in a for a in ans):
        return {"ok": False, "ms": ms, "msg": f"Expected \"{m['dnsExpect']}\", got {', '.join(ans)[:100]}"}
    return {"ok": True, "ms": ms, "msg": ", ".join(ans)[:100]}

def chk_domain(m):
    t0 = time.time()
    try: d = http_json(f"https://rdap.org/domain/{m['target']}", "application/rdap+json")
    except urllib.error.HTTPError as e: return {"ok": False, "ms": int((time.time() - t0) * 1000), "msg": f"Registry lookup failed (HTTP {e.code})"}
    ms = int((time.time() - t0) * 1000)
    ev = next((e for e in d.get("events", []) if e.get("eventAction") == "expiration"), None)
    if not ev: return {"ok": True, "ms": ms, "msg": "Registry gives no expiry date"}
    exp = time.mktime(time.strptime(ev["eventDate"][:19], "%Y-%m-%dT%H:%M:%S")) - time.timezone
    days = int((exp - time.time()) // 86400)
    return {"ok": days > m.get("daysWarn", 14), "ms": ms, "msg": f"Expired {-days} days ago" if days < 0 else f"Expires in {days} days"}

def chk_heartbeat(m):
    v = kget("hbt:" + m["token"]); age = now_ms() - (int(v) if v else m["created"])
    return {"ok": age <= m["interval"] * 60000 + 60000, "ms": 0, "msg": f"Last ping {dur(age)} ago" if v else "No ping received yet"}

def run_check(m):
    t0 = time.time()
    try:
        return {"http": chk_http, "keyword": chk_http, "tcp": chk_tcp, "dns": chk_dns, "domain": chk_domain, "heartbeat": chk_heartbeat}[m["type"]](m)
    except Exception as e:
        reason = getattr(e, "reason", e)
        msg = f"Timeout after {TIMEOUT}s" if isinstance(e, socket.timeout) or isinstance(reason, socket.timeout) or "timed out" in str(reason) else str(reason) or e.__class__.__name__
        return {"ok": False, "ms": int((time.time() - t0) * 1000), "msg": msg[:140]}

# ===================== STATE + SCHEDULER =====================
def add_event(m, t, up, msg):
    m["events"] = ([{"t": t, "up": up, "msg": str(msg)[:120]}] + m.get("events", []))[:10]

def apply(m, r, now):
    alert = None
    if not r["ok"]:
        hr = int(now // 3600000); hf = m.setdefault("hf", {}); hf[str(hr)] = hf.get(str(hr), 0) + 1
        for k in [k for k in hf if int(k) < hr - 720]: del hf[k]
    m["last"] = {"t": now, "ok": r["ok"], "ms": r.get("ms", 0), "status": r.get("status", 0), "msg": r["msg"]}
    if r["ok"]:
        if m.get("up") is False:
            alert = f"✅ <b>{esc(m['name'])}</b> is back UP\nDowntime: {dur(now - m['since'])}\n{esc(r['msg'])}"
            add_event(m, now, True, "Recovered: " + r["msg"]); m["up"] = True; m["since"] = now; m["fails"] = 0
        elif m.get("up") is not True or m.get("fails"):
            if m.get("up") is not True: m["since"] = now
            m["up"] = True; m["fails"] = 0
    else:
        m["fails"] = m.get("fails", 0) + 1
        if m["fails"] >= FAILS_BEFORE_DOWN and m.get("up") is not False:
            m["up"] = False; m["since"] = now
            tgt = "" if m["type"] == "heartbeat" else esc(m["target"]) + (":" + str(m["port"]) if m.get("port") else "") + "\n"
            alert = f"🔴 <b>{esc(m['name'])}</b> is DOWN\n{tgt}Reason: {esc(r['msg'])}"
            add_event(m, now, False, r["msg"])
    m["sp"] = (m.get("sp", []) + [[now, int(r.get("ms") or 0) if r["ok"] else 0]])[-120:]
    return alert

period_of = lambda m: 1 if m["type"] == "heartbeat" else 1440 if m["type"] == "domain" else m.get("interval", 5)
def is_due(m, minute): return (minute + int(m["id"][:6], 16)) % period_of(m) == 0

STATS = {"started": time.time(), "last_tick": 0, "ticks": 0, "checks": 0}
POOL = ThreadPoolExecutor(max_workers=WORKERS)

def run_tick(minute):
    t0 = time.time(); jobs = []
    for uid in jget("idx") or []:
        u = jget("u:" + uid)
        for m in (u or {}).get("monitors", []):
            if not m.get("paused") and is_due(m, minute): jobs.append((uid, m["id"], POOL.submit(run_check, dict(m))))
    by = {}
    for uid, mid, fut in jobs: by.setdefault(uid, []).append((mid, fut.result()))
    for uid, results in by.items():
        alerts = []
        with ULOCK:                       # re-read the user so dashboard edits made meanwhile are never lost
            u = jget("u:" + uid)
            if not u: continue
            now = now_ms()
            for mid, res in results:
                fm = next((x for x in u["monitors"] if x["id"] == mid), None)
                if fm: a = apply(fm, res, now); alerts += [a] if a else []
            kput("u:" + uid, u)
        for a in alerts: threading.Thread(target=safe, args=(notify_user, u, a), daemon=True).start()
    STATS.update(last_tick=time.time(), ticks=STATS["ticks"] + 1, checks=STATS["checks"] + len(jobs))
    if jobs: log(f"minute tick: {len(jobs)} checks in {time.time() - t0:.1f}s")

def scheduler():
    """Wakes up exactly at the start of every minute and launches that minute's checks."""
    log("scheduler started - checking every minute on the minute")
    while True:
        nxt = (int(time.time() // 60) + 1) * 60
        while time.time() < nxt: time.sleep(min(0.5, max(0.001, nxt - time.time())))
        threading.Thread(target=safe, args=(run_tick, int(nxt // 60)), daemon=True).start()
        if int(nxt // 60) % 30 == 0: safe(purge)

# ===================== AUTH =====================
def start_session(uid, secure):
    sid = rand(32); kput("s:" + sha256(sid), uid, SESSION_TTL)
    return 200, {"ok": True}, {"Set-Cookie": f"sid={sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_TTL}" + ("; Secure" if secure else "")}

def issue_otp(key, extra=None):
    code = str(secrets.randbelow(1000000)).zfill(6)
    kput("otp:" + key, {"h": sha256(code + ":" + key), "tries": 0, "extra": extra}, OTP_TTL); return code
def check_otp(key, code):
    o = jget("otp:" + key)
    if not o: return None, "Code expired or not requested."
    if o["tries"] >= 5: kdel("otp:" + key); return None, "Too many attempts. Request a new code."
    if not safe_eq(o["h"], sha256(str(code or "").strip() + ":" + key)):
        o["tries"] += 1; kput("otp:" + key, o, OTP_TTL); return None, "Wrong code."
    kdel("otp:" + key); return o.get("extra") or {}, None

def auth_of(h):
    k = h.get("Authorization", "")
    k = k[7:].strip() if k.startswith("Bearer ") else h.get("X-Api-Key", "")
    if k:
        if not re.fullmatch(r"ahm_[a-f0-9]{32}", k): return None
        uid = kget("ak:" + sha256(k)); return {"uid": uid, "api": True} if uid else None
    m = re.search(r"(?:^|;\s*)sid=([a-f0-9]{64})", h.get("Cookie", ""))
    uid = m and kget("s:" + sha256(m.group(1)))
    return {"uid": uid, "api": False} if uid else None

def handle_auth(route, b, ip, secure):
    bad = lambda msg, s=400: (s, {"error": msg}, {})
    if not limit("rli:" + ip, 60, 3600): return bad("Too many requests. Try again later.", 429)
    email = norm_email(b.get("email"))
    if route == "signup":
        name = str(b.get("name") or "").strip()[:60]; pw = str(b.get("password") or "")
        if not name: return bad("Enter your name")
        if not EMAIL_RE.match(email): return bad("Enter a valid email address")
        if not 8 <= len(pw) <= 200: return bad("Password must be at least 8 characters")
        if kget("acc:" + email): return bad("An account with this email already exists. Please sign in.", 409)
        if not limit("rl:signup:" + email, 5, 900): return bad("Too many codes requested. Try again in 15 minutes.", 429)
        code = issue_otp("signup:" + email, {"name": name, "ph": make_ph(pw)})
        try: e = otp_email("signup", code); send_mail(email, e["subject"], e["html"], e["text"])
        except Exception as ex: return bad("Could not send the email: " + str(ex), 502)
        return 200, {"ok": True}, {}
    if route == "verify":
        x, err = check_otp("signup:" + email, b.get("code"))
        if err: return bad(err)
        with ULOCK:
            if kget("acc:" + email): return bad("Account already exists. Please sign in.", 409)
            uid = rand(8); kput("acc:" + email, {"uid": uid, "ph": x["ph"]})
            kput("u:" + uid, {"id": uid, "email": email, "name": x["name"], "tg": None, "tgUser": None, "notify": {"tg": True, "email": True},
                              "keys": [], "monitors": [], "created": now_ms()})
            idx = jget("idx") or []; idx.append(uid); kput("idx", idx)
        return start_session(uid, secure)
    if route == "login":
        if not limit("rl:pw:" + email, 10, 900): return bad("Too many attempts. Try again in 15 minutes.", 429)
        a = jget("acc:" + email)
        return start_session(a["uid"], secure) if a and verify_pw(str(b.get("password") or ""), a["ph"]) else bad("Invalid email or password.", 401)
    if route in ("otp", "forgot"):
        purpose = "login" if route == "otp" else "reset"
        if not EMAIL_RE.match(email): return bad("Enter a valid email address")
        if jget("acc:" + email) and limit(f"rl:{purpose}:{email}", 5, 900):
            code = issue_otp(purpose + ":" + email)
            try: e = otp_email(purpose, code); send_mail(email, e["subject"], e["html"], e["text"])
            except Exception as ex: return bad("Could not send the email: " + str(ex), 502)
        return 200, {"ok": True}, {}
    if route == "otp/verify":
        _, err = check_otp("login:" + email, b.get("code"))
        if err: return bad(err)
        a = jget("acc:" + email)
        return start_session(a["uid"], secure) if a else bad("Account not found", 404)
    if route == "reset":
        pw = str(b.get("password") or "")
        if not 8 <= len(pw) <= 200: return bad("Password must be at least 8 characters")
        _, err = check_otp("reset:" + email, b.get("code"))
        if err: return bad(err)
        a = jget("acc:" + email)
        if not a: return bad("Account not found", 404)
        a["ph"] = make_ph(pw); kput("acc:" + email, a); return start_session(a["uid"], secure)
    if route in ("tg", "tg/verify"):
        s = str(b.get("id") or "").strip().lstrip("@").lower()
        if not s or len(s) > 64: return bad("Enter your Telegram username or ID")
        uid = kget(("tg:" if s.isdigit() else "tgun:") + s); u = uid and jget("u:" + uid)
        if not u or not u.get("tg"): return bad("No account is linked to this Telegram. Sign in with email, then open Settings → Connect Telegram.", 404)
        if route == "tg":
            if not limit("rl:tg:" + uid, 5, 900): return bad("Too many codes requested. Try again in 15 minutes.", 429)
            code = issue_otp("tg:" + uid)
            r = tsend(u["tg"], f"🔐 Your {SITE_NAME} login code: <code>{code}</code>\nValid for 10 minutes. If this wasn't you, ignore this message.")
            return (200, {"ok": True}, {}) if r.get("ok") else bad("Could not message you on Telegram.", 502)
        _, err = check_otp("tg:" + uid, b.get("code"))
        return bad(err) if err else start_session(uid, secure)
    return bad("Not found", 404)

# ===================== API =====================
def handle_api(method, path, b, h, ip, secure):
    err = lambda msg, s=400: (s, {"error": msg}, {})
    if path.startswith("/api/auth/") and method == "POST": return handle_auth(path[10:], b, ip, secure)
    a = auth_of(h)
    if not a: return err("Not logged in", 401)
    uid = a["uid"]
    if a["api"] and not path.startswith("/api/monitors"): return err("Not available with API keys", 403)
    if path == "/api/logout" and method == "POST":
        m = re.search(r"sid=([a-f0-9]{64})", h.get("Cookie", ""))
        if m: kdel("s:" + sha256(m.group(1)))
        return 200, {"ok": True}, {"Set-Cookie": "sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"}
    u0 = jget("u:" + uid)
    if not u0: return err("Account not found", 401)

    if path == "/api/me" and method == "GET":
        return 200, {"email": u0["email"], "name": u0["name"], "tg": bool(u0.get("tg")), "tgUser": u0.get("tgUser") or "", "notify": u0.get("notify") or {},
                     "keys": [{k: x[k] for k in ("id", "name", "prefix", "created")} for x in u0.get("keys", [])],
                     "monitors": u0["monitors"], "max": MAX_MONITORS}, {}
    if path == "/api/monitors" and method == "GET": return 200, {"monitors": u0["monitors"]}, {}

    if path == "/api/monitors" and method == "POST":
        if len(u0["monitors"]) >= MAX_MONITORS: return err(f"Limit of {MAX_MONITORS} monitors reached")
        m, e = build_monitor(b)
        if e: return err(e)
        if m["type"] == "heartbeat": kput("hb:" + m["token"], uid)
        else: apply(m, run_check(m), now_ms())
        with ULOCK:
            u = jget("u:" + uid)
            if len(u["monitors"]) >= MAX_MONITORS: return err(f"Limit of {MAX_MONITORS} monitors reached")
            u["monitors"].append(m); kput("u:" + uid, u)
        return 200, {"ok": True, "monitor": m}, {}

    mt = re.fullmatch(r"/api/monitors/([a-f0-9]{16})(/check|/toggle|/share|/unshare)?", path)
    if mt:
        mid, act = mt.group(1), mt.group(2)
        old = next((x for x in u0["monitors"] if x["id"] == mid), None)
        if not old: return err("Monitor not found", 404)
        res = run_check(dict(old)) if method == "POST" and act == "/check" else None   # network call outside the lock
        alert = None
        with ULOCK:
            u = jget("u:" + uid); m = next((x for x in u["monitors"] if x["id"] == mid), None)
            if not m: return err("Monitor not found", 404)
            if method == "DELETE":
                u["monitors"].remove(m); cleanup(m); kput("u:" + uid, u); return 200, {"ok": True}, {}
            if method == "POST" and act == "/share":
                if not m.get("pub"): m["pub"] = rand(12); kput("pub:" + m["pub"], {"uid": uid, "id": m["id"]})
            elif method == "POST" and act == "/unshare":
                if m.get("pub"): kdel("pub:" + m["pub"]); m["pub"] = None
            elif method == "POST" and act == "/toggle": m["paused"] = not m.get("paused")
            elif method == "POST" and act == "/check": alert = apply(m, res, now_ms())
            else: return err("Not found", 404)
            kput("u:" + uid, u)
        if alert: threading.Thread(target=safe, args=(notify_user, u, alert), daemon=True).start()
        return 200, {"ok": True, "monitor": m}, {}

    with ULOCK:
        u = jget("u:" + uid)
        if path == "/api/settings" and method == "POST":
            if isinstance(b.get("name"), str) and b["name"].strip(): u["name"] = b["name"].strip()[:60]
            u["notify"] = {"tg": b.get("notifyTg") is not False, "email": b.get("notifyEmail") is not False}
            kput("u:" + uid, u); return 200, {"ok": True}, {}
        if path == "/api/tg/link" and method == "POST":
            code = rand(8); kput("lnk:" + code, uid, 600)
            return 200, {"link": f"https://t.me/{BOT_USERNAME}?start={code}"}, {}
        if path == "/api/tg/unlink" and method == "POST":
            if u.get("tg"): kdel("tg:" + u["tg"])
            if u.get("tgUser"): kdel("tgun:" + u["tgUser"])
            u["tg"] = None; u["tgUser"] = None; kput("u:" + uid, u); return 200, {"ok": True}, {}
        if path == "/api/keys" and method == "POST":
            if len(u.get("keys", [])) >= MAX_KEYS: return err(f"Limit of {MAX_KEYS} API keys reached")
            key = "ahm_" + rand(16)
            rec = {"id": rand(4), "name": str(b.get("name") or "").strip()[:40] or "My key", "prefix": key[:10], "hash": sha256(key), "created": now_ms()}
            u["keys"] = u.get("keys", []) + [rec]; kput("ak:" + rec["hash"], uid); kput("u:" + uid, u)
            return 200, {"ok": True, "key": key}, {}
        km = re.fullmatch(r"/api/keys/([a-f0-9]{8})", path)
        if km and method == "DELETE":
            k = next((x for x in u.get("keys", []) if x["id"] == km.group(1)), None)
            if not k: return err("Key not found", 404)
            u["keys"] = [x for x in u["keys"] if x["id"] != k["id"]]; kdel("ak:" + k["hash"]); kput("u:" + uid, u)
            return 200, {"ok": True}, {}
    return err("Not found", 404)

def public_view(token):
    ref = jget("pub:" + token); u = ref and jget("u:" + ref["uid"])
    m = u and next((x for x in u.get("monitors", []) if x["id"] == ref["id"] and x.get("pub") == token), None)
    if not m: return None
    l = m.get("last")
    return {"name": m["name"], "type": m["type"], "up": m.get("up"), "paused": bool(m.get("paused")), "since": m.get("since"), "created": m.get("created"),
            "interval": m.get("interval"), "last": {"t": l["t"], "ok": l["ok"], "ms": l["ms"]} if l else None, "hf": m.get("hf", {}),
            "sp": m.get("sp", [])[-60:], "events": [{"t": e["t"], "up": e["up"]} for e in m.get("events", [])[:6]]}

# ===================== HTTP SERVER =====================
def read_web(name, default=b""):
    try:
        with open(os.path.join(WEB, name), "rb") as f: return f.read()
    except Exception: return default
PAGES = {n: read_web(n) for n in ("index.html", "public.html", "favicon.svg", "icon.png")}
CSP = "default-src 'none'; img-src 'self' data:; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Aharmonitor"
    def log_message(self, *a): pass
    def ip(self): return (self.headers.get("X-Forwarded-For") or self.client_address[0]).split(",")[0].strip()
    def secure(self): return self.headers.get("X-Forwarded-Proto", "").split(",")[0].strip() == "https"
    def out(self, status, body, ctype="application/json", extra=None):
        if not isinstance(body, bytes): body = (body if isinstance(body, str) else json.dumps(body)).encode()
        self.send_response(status); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD": self.wfile.write(body)
    def page(self, name, extra=None):
        hd = {"X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Content-Security-Policy": CSP, "Cache-Control": "no-cache"}
        hd.update(extra or {}); self.out(200, PAGES[name], "text/html; charset=utf-8", hd)
    def handle_any(self):
        try:
            p = urllib.parse.urlparse(self.path).path; m = self.command
            if m in ("GET", "HEAD"):
                if p == "/": return self.page("index.html")
                if p.startswith("/s/"): return self.page("public.html", {"X-Robots-Tag": "noindex"})
                if p == "/favicon.svg": return self.out(200, PAGES["favicon.svg"], "image/svg+xml", {"Cache-Control": "public, max-age=86400"})
                if p in ("/icon.png", "/favicon.ico", "/apple-touch-icon.png"): return self.out(200, PAGES["icon.png"], "image/png", {"Cache-Control": "public, max-age=86400"})
                if p in ("/health", "/healthz"):
                    return self.out(200, {"ok": True, "uptime_s": int(time.time() - STATS["started"]), "ticks": STATS["ticks"], "checks_run": STATS["checks"],
                                          "last_tick_age_s": round(time.time() - STATS["last_tick"], 1) if STATS["last_tick"] else None})
                if p.startswith("/api/public/"):
                    t = p[12:]
                    v = public_view(t) if re.fullmatch(r"[a-f0-9]{24}", t) else None
                    return self.out(200, v, extra={"Cache-Control": "public, max-age=20", "Access-Control-Allow-Origin": "*"}) if v else self.out(404, {"error": "Not found"})
                if p.startswith("/hb/"): return self.heartbeat(p[4:])
                if p == "/mailtest":
                    if not limit("rl:mailtest:" + self.ip(), 6, 3600): return self.out(429, {"error": "Too many tests, try later"})
                    try: e = otp_email("login", "123456"); send_mail(GMAIL_USER, e["subject"], e["html"], e["text"])
                    except Exception as ex: return self.out(500, {"ok": False, "error": str(ex)})
                    return self.out(200, {"ok": True, "sentTo": GMAIL_USER, "note": "Check the inbox AND spam folder" if GMAIL_APP_PASSWORD else "GMAIL_APP_PASSWORD not set: message printed in the server log"})
            if p.startswith("/hb/") and m == "POST": return self.heartbeat(p[4:])
            if p.startswith("/api/") and m in ("GET", "POST", "DELETE"):
                org = self.headers.get("Origin")
                if m != "GET" and org and not self.headers.get("Authorization"):
                    okh = {self.headers.get("Host"), self.headers.get("X-Forwarded-Host"), urllib.parse.urlparse(SITE_URL).netloc}
                    if urllib.parse.urlparse(org).netloc not in okh: return self.out(403, {"error": "Bad origin"})
                b = {}
                if m == "POST":
                    n = min(int(self.headers.get("Content-Length") or 0), 100000)
                    try: b = json.loads(self.rfile.read(n) or b"{}")
                    except Exception: b = {}
                    if not isinstance(b, dict): b = {}
                st, body, hd = handle_api(m, p, b, self.headers, self.ip(), self.secure())
                return self.out(st, body, extra=hd)
            self.out(404, "Not found", "text/plain")
        except Exception as e:
            log("request error:", traceback.format_exc()); self.out(500, {"error": str(e) or "Server error"})
    def heartbeat(self, t):
        if not re.fullmatch(r"[a-f0-9]{24}", t) or not kget("hb:" + t): return self.out(404, "Unknown token", "text/plain")
        kput("hbt:" + t, str(now_ms())); self.out(200, "OK", "text/plain")
    do_GET = do_POST = do_DELETE = do_HEAD = handle_any

class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128

if __name__ == "__main__":
    for n in ("index.html", "public.html"):
        if not PAGES[n]: sys.exit(f"web/{n} is missing - keep the web/ folder next to app.py")
    if not GMAIL_APP_PASSWORD: log("WARNING: GMAIL_APP_PASSWORD is not set - OTP emails are only printed in this log")
    threading.Thread(target=scheduler, daemon=True).start()
    threading.Thread(target=tg_poll, daemon=True).start()
    log(f"{SITE_NAME} listening on 0.0.0.0:{PORT}  data={DATA_DIR}")
    try: Server(("0.0.0.0", PORT), H).serve_forever()
    except KeyboardInterrupt: pass
