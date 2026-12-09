import glob
import html
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, deque
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from zoneinfo import ZoneInfo

TOKEN = os.environ["TELEGRAM_BOT_TOKEN"]
CHAT_ID = os.environ["TELEGRAM_CHAT_ID"]
LOG = os.environ.get("COWRIE_LOG", "/var/log/cowrie/cowrie.json")
WEB_LOG = os.environ.get("WEBTRAP_LOG", "/var/log/webtrap/webtrap.json")
GEOIP_DB = os.environ.get("GEOIP_DB", "/etc/geoip/GeoLite2-City.mmdb")
SPIKE_THRESHOLD = int(os.environ.get("SPIKE_THRESHOLD", "50"))
SPIKE_WINDOW = 600
COOLDOWN = int(os.environ.get("ALERT_COOLDOWN", "1800"))
DIGEST_TIME = os.environ.get("DIGEST_TIME", "20:00")
TZ = ZoneInfo(os.environ.get("TZ_NAME", "Europe/Bratislava"))
API = f"https://api.telegram.org/bot{TOKEN}"
VT_URL = "https://www.virustotal.com/gui/file/"
KEEP_DAYS = 31

# period key -> (number of hours, heading text)
PERIODS = {
    "24h": (24, "posledných 24 hodín"),
    "7d": (168, "posledných 7 dní"),
    "30d": (720, "posledných 30 dní"),
}
BUTTONS = [("24h", "1 deň"), ("7d", "7 dní"), ("30d", "30 dní")]

try:
    import maxminddb
    geo = maxminddb.open_database(GEOIP_DB)
except Exception as exc:
    print("GeoIP disabled:", exc, flush=True)
    geo = None


@lru_cache(maxsize=20000)
def country(ip):
    if geo is None:
        return "?"
    try:
        rec = geo.get(ip) or {}
        return rec.get("country", {}).get("iso_code", "?")
    except Exception:
        return "?"


def flag(cc):
    """ISO country code -> flag emoji (BG -> two regional indicator letters)."""
    if len(cc) == 2 and cc.isalpha():
        return "".join(chr(0x1F1E6 + ord(ch) - ord("A")) for ch in cc.upper())
    return "\U0001F3F3️"


def fmt(n):
    return f"{n:,}".replace(",", " ")


# ---------- Telegram API ----------

def tg(method, params, timeout=10):
    data = urllib.parse.urlencode(params).encode()
    with urllib.request.urlopen(f"{API}/{method}", data, timeout=timeout) as resp:
        return json.load(resp)


def _params(text, buttons, parse_html):
    params = {"chat_id": CHAT_ID, "text": text[:4000], "disable_web_page_preview": "true"}
    if parse_html:
        params["parse_mode"] = "HTML"
    if buttons:
        params["reply_markup"] = json.dumps({"inline_keyboard": buttons})
    return params


def send(text, buttons=None, parse_html=False):
    try:
        return tg("sendMessage", _params(text, buttons, parse_html))["result"]["message_id"]
    except urllib.error.HTTPError as exc:
        print("Telegram error:", exc.read().decode(errors="replace"), flush=True)
    except Exception as exc:
        print("Telegram error:", exc, flush=True)
    return None


def edit(message_id, text, buttons=None, parse_html=False):
    params = _params(text, buttons, parse_html)
    params["message_id"] = message_id
    try:
        tg("editMessageText", params)
    except urllib.error.HTTPError as exc:
        body = exc.read().decode(errors="replace")
        if "not modified" not in body:
            print("Edit error:", body, flush=True)
    except Exception as exc:
        print("Edit error:", exc, flush=True)


# ---------- statistics kept in memory (hourly buckets, last 31 days) ----------

STAT_EVENTS = ("cowrie.session.connect", "cowrie.login.success",
               "cowrie.login.failed", "cowrie.session.file_download")
RECENT_HOURS = 26             # newer hours: own bucket; older hours: merged into a day bucket

stats_lock = threading.Lock()
buckets = {}                  # "YYYY-MM-DDTHH" (hour, UTC) or "YYYY-MM-DD" (day, UTC) -> counters
stats_ready = threading.Event()


def new_bucket():
    return {"connect": 0, "success": 0, "commands": 0, "web": 0, "files": 0,
            "ips": set(), "countries": Counter(), "passwords": Counter(),
            "users": Counter(), "hashes": Counter()}


def merge(dst, src):
    for k in ("connect", "success", "commands", "web", "files"):
        dst[k] += src[k]
    dst["ips"] |= src["ips"]
    for k in ("countries", "passwords", "users", "hashes"):
        dst[k].update(src[k])


def hour_key(dt):
    return dt.strftime("%Y-%m-%dT%H")


def cutoff_key(hours):
    return hour_key(datetime.now(timezone.utc) - timedelta(hours=hours - 1))


def event_hour(e):
    """UTC hour key ("YYYY-MM-DDTHH") of an event, current hour if it has no usable timestamp."""
    ts = str(e.get("timestamp") or e.get("time") or "")
    if len(ts) >= 13 and (ts.endswith("Z") or len(ts) == 19 or "+00:00" in ts):
        return ts[:13]
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return hour_key(dt.astimezone(timezone.utc))
    except ValueError:
        return hour_key(datetime.now(timezone.utc))


def trim(c, limit=6000, keep=2000):
    """Day buckets keep only the most frequent passwords / names so memory stays small."""
    if len(c) > limit:
        top = c.most_common(keep)
        c.clear()
        c.update(dict(top))


def compact():
    """Merge old hour buckets into day buckets and delete days older than KEEP_DAYS (lock held)."""
    recent = cutoff_key(RECENT_HOURS)
    oldest_day = cutoff_key(KEEP_DAYS * 24)[:10]
    for key in [k for k in buckets if len(k) == 13 and k < recent]:
        b = buckets.pop(key)
        day = buckets.get(key[:10])
        if day is None:
            buckets[key[:10]] = b
        else:
            merge(day, b)
            trim(day["passwords"])
            trim(day["users"])
    for key in [k for k in buckets if k[:10] < oldest_day]:
        del buckets[key]


_recent = [""]                # cached cutoff of RECENT_HOURS, refreshed with each new hour bucket


def record(hour, eid, e):
    """Add one event to the counters of its hour (old hours go to the day bucket)."""
    if len(hour) != 13:
        return
    with stats_lock:
        key = hour if hour >= _recent[0] else hour[:10]
        b = buckets.get(key)
        if b is None:
            if len(key) == 13:
                _recent[0] = cutoff_key(RECENT_HOURS)
                compact()
                key = hour if hour >= _recent[0] else hour[:10]
                b = buckets.get(key)
            if b is None:
                b = buckets[key] = new_bucket()
        if eid == "cowrie.command.input":
            b["commands"] += 1
        elif eid == "cowrie.session.connect":
            b["connect"] += 1
            ip = e.get("src_ip")
            if ip:
                b["ips"].add(sys.intern(ip))
                b["countries"][country(ip)] += 1
        elif eid in ("cowrie.login.success", "cowrie.login.failed"):
            if eid == "cowrie.login.success":
                b["success"] += 1
            b["passwords"][sys.intern(str(e.get("password", ""))[:100])] += 1
            b["users"][sys.intern(str(e.get("username", ""))[:100])] += 1
            if len(key) == 10:
                trim(b["passwords"])
                trim(b["users"])
        elif eid == "cowrie.session.file_download":
            b["files"] += 1
            if e.get("shasum"):
                b["hashes"][sys.intern(e["shasum"])] += 1
        elif eid == "web.login":
            b["web"] += 1


def ts_hour(line):
    """Hour key from a raw Cowrie log line without parsing the whole JSON."""
    i = line.find('"timestamp"')
    if i < 0:
        return ""
    j = line.find('"', line.find(":", i) + 1)
    return line[j + 1:j + 14] if j >= 0 else ""


def scan(path, cutoff):
    """Read one log file into the counters. Returns the byte offset where reading stopped."""
    with open(path, "rb") as f:
        for raw in f:
            if not raw.endswith(b"\n"):               # half-written last line: the live reader takes it
                return f.tell() - len(raw)
            line = raw.decode("utf-8", "replace")
            if '"cowrie.command.input"' in line:          # most frequent event: no JSON parsing
                h = ts_hour(line)
                if h >= cutoff:
                    record(h, "cowrie.command.input", None)
                continue
            if '"web.login"' not in line and not any(ev in line for ev in STAT_EVENTS):
                continue
            try:
                e = json.loads(line)
            except ValueError:
                continue
            h = event_hour(e)
            if h >= cutoff:
                record(h, e.get("eventid", ""), e)
        return f.tell()


def backfill():
    """Load the last 31 days from existing log files, return where the live readers continue."""
    started = time.time()
    cutoff = cutoff_key(KEEP_DAYS * 24)
    for p in sorted(glob.glob(LOG + ".*")):
        suffix = p.rsplit(".", 1)[-1]
        if len(suffix) == 10 and suffix < cutoff[:10]:     # rotated file older than 31 days
            continue
        try:
            scan(p, cutoff)
        except OSError as exc:
            print("Backfill error:", p, exc, flush=True)
    positions = {}
    for path in (LOG, WEB_LOG):
        try:
            inode = os.stat(path).st_ino
            positions[path] = (inode, scan(path, cutoff))
        except OSError:
            positions[path] = (None, 0)
    stats_ready.set()
    print(f"Štatistika načítaná z logov za {time.time() - started:.0f} s "
          f"({len(buckets)} blokov)", flush=True)
    return positions


def build_stats(period):
    hours, label = PERIODS[period]
    cutoff = cutoff_key(hours)
    with stats_lock:
        sel = [b for k, b in buckets.items()
               if (len(k) == 13 and k >= cutoff) or (len(k) == 10 and hours > 24 and k >= cutoff[:10])]
        total = {k: sum(b[k] for b in sel) for k in ("connect", "success", "commands", "web", "files")}
        ips = set().union(*(b["ips"] for b in sel)) if sel else set()
        countries, passwords, users, hashes = Counter(), Counter(), Counter(), Counter()
        for b in sel:
            countries.update(b["countries"])
            passwords.update(b["passwords"])
            users.update(b["users"])
            hashes.update(b["hashes"])

    def ranked(items):
        if not items:
            return ["–"]
        return [f"{i}. <code>{html.escape(k) or '(prázdne)'}</code> – {fmt(v)}"
                for i, (k, v) in enumerate(items, 1)]

    lines = [
        f"\U0001F4CA <b>Štatistika – {label}</b>",
        "",
        f"\U0001F50C Pripojenia: <b>{fmt(total['connect'])}</b>",
        f"\U0001F310 Unikátne IP: <b>{fmt(len(ips))}</b>",
        f"\U0001F513 Prihlásenia do pasce: <b>{fmt(total['success'])}</b>",
        f"⌨️ Zadané príkazy: <b>{fmt(total['commands'])}</b>",
        f"\U0001F578️ Web pasca – prihlásenia: <b>{fmt(total['web'])}</b>",
        f"☣️ Súbory v karanténe: <b>{fmt(total['files'])}</b> (unikátne: {fmt(len(hashes))})",
        "",
        "\U0001F30D <b>Top krajiny</b>",
    ]
    lines += [f"{flag(k)} {html.escape(k)} – {fmt(v)}" for k, v in countries.most_common(5)] or ["–"]
    lines += ["", "\U0001F511 <b>Top heslá</b>"] + ranked(passwords.most_common(5))
    lines += ["", "\U0001F464 <b>Top mená</b>"] + ranked(users.most_common(5))
    if hashes:
        lines += ["", "☣️ <b>Top súbory</b> (odkaz na VirusTotal)"]
        lines += [f'{n}. <a href="{VT_URL}{html.escape(h)}">{html.escape(h[:12])}…</a> – {fmt(v)}'
                  for n, (h, v) in enumerate(hashes.most_common(3), 1)]
    lines += ["", f"\U0001F552 <i>Aktualizované {datetime.now(TZ):%d.%m. %H:%M}</i>"]
    return "\n".join(lines)


def stats_buttons(active):
    return [[{"text": ("✅ " if key == active else "") + text,
              "callback_data": f"stats:{key}"} for key, text in BUTTONS]]


def show_stats(period, message_id=None):
    if not stats_ready.is_set():
        text = "⏳ Štatistika sa ešte pripravuje (načítavam logy), skúste o chvíľu."
        if message_id is None:
            send(text, stats_buttons(period))
        else:
            edit(message_id, text, stats_buttons(period))
        return
    try:
        text = build_stats(period)
    except Exception as exc:
        print("Stats error:", repr(exc), flush=True)
        text = "⚠️ Štatistiku sa nepodarilo vytvoriť"
        if message_id is None:
            send(text, stats_buttons(period))
        else:
            edit(message_id, text, stats_buttons(period))
        return
    if message_id is None:
        send(text, stats_buttons(period), parse_html=True)
    else:
        edit(message_id, text, stats_buttons(period), parse_html=True)
    print(f"Štatistika {period} odoslaná", flush=True)


def digest_loop():
    hour, minute = (int(x) for x in DIGEST_TIME.split(":"))
    while True:
        now = datetime.now(TZ)
        target = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
        if target <= now:
            target += timedelta(days=1)
        time.sleep((target - now).total_seconds())
        show_stats("24h")


# ---------- Telegram commands and buttons ----------

HELP_TEXT = ("Príkazy:\n"
             "/stats – štatistika (1 deň, 7 dní, 30 dní)\n"
             "/help – zoznam príkazov")


def commands_loop():
    offset = None
    connected = False
    while True:
        params = {"timeout": 50}
        if offset is not None:
            params["offset"] = offset
        try:
            updates = tg("getUpdates", params, timeout=60).get("result", [])
        except Exception as exc:
            print("Polling error:", exc, flush=True)
            connected = False
            time.sleep(5)
            continue
        if not connected:
            print("Telegram spojenie OK, čakám na príkazy", flush=True)
            connected = True
        for upd in updates:
            offset = upd["update_id"] + 1
            try:
                handle_update(upd)
            except Exception as exc:
                print("Update error:", repr(exc), flush=True)


def handle_update(upd):
    cq = upd.get("callback_query")
    if cq:
        msg = cq.get("message", {})
        try:
            tg("answerCallbackQuery", {"callback_query_id": cq["id"]})
        except Exception:
            pass
        data = cq.get("data", "")
        print("Tlačidlo:", data, flush=True)
        if str(msg.get("chat", {}).get("id")) == str(CHAT_ID) and data.startswith("stats:"):
            period = data.split(":", 1)[1]
            if period in PERIODS:
                show_stats(period, msg.get("message_id"))
        return

    msg = upd.get("message") or {}
    if str(msg.get("chat", {}).get("id")) != str(CHAT_ID):
        return
    cmd = (msg.get("text") or "").strip().split("@")[0]
    print("Príkaz:", cmd[:30], flush=True)
    if cmd == "/stats":
        show_stats("24h")
    elif cmd in ("/start", "/help"):
        send(HELP_TEXT)


# ---------- reading logs in real time ----------

def follow(path, start=None):
    """Yield new lines of a log file, survive daily rotation.
    start = (inode, offset): continue where the backfill stopped."""
    f, inode, buf = None, None, b""
    while True:
        try:
            st = os.stat(path)
        except FileNotFoundError:
            time.sleep(2)
            continue
        if f is None or st.st_ino != inode:
            first_open = f is None
            if f:
                f.close()
            f = open(path, "rb")
            if first_open and start is None:
                f.seek(0, os.SEEK_END)
            elif first_open and start[0] == st.st_ino:
                f.seek(start[1])
            inode, buf = st.st_ino, b""
        elif st.st_size < f.tell():
            f.seek(0)
            buf = b""
        chunk = f.readline()
        if chunk:
            buf += chunk
            if buf.endswith(b"\n"):
                yield buf.decode("utf-8", "replace")
                buf = b""
        else:
            time.sleep(1)


def web_loop(start):
    for raw in follow(WEB_LOG, start):
        if '"web.login"' not in raw:
            continue
        try:
            e = json.loads(raw)
        except ValueError:
            continue
        record(str(e.get("timestamp", ""))[:13], "web.login", e)


last_alert = {}


def cooldown_ok(key):
    now = time.time()
    if now - last_alert.get(key, 0) >= COOLDOWN:
        last_alert[key] = now
        return True
    return False


def main():
    print("Bot štartuje", flush=True)
    threading.Thread(target=digest_loop, daemon=True).start()
    threading.Thread(target=commands_loop, daemon=True).start()
    for _ in range(5):                       # DNS / network may not be ready right after start
        if send(f"\U0001F7E2 Honeypot bot spustený (denný prehľad o {DIGEST_TIME}, štatistika: /stats)"):
            break
        time.sleep(10)

    positions = backfill()
    threading.Thread(target=web_loop, args=(positions[WEB_LOG],), daemon=True).start()

    sessions = {}
    attempts = deque()
    for raw in follow(LOG, positions[LOG]):
        try:
            e = json.loads(raw)
        except ValueError:
            continue
        eid = e.get("eventid", "")
        sid = e.get("session")
        ip = e.get("src_ip", "?")
        record(str(e.get("timestamp", ""))[:13], eid, e)

        if len(sessions) > 5000:
            sessions.clear()
        s = sessions.setdefault(sid, {"ip": ip, "user": None, "pw": None, "cmds": [], "ok": False})

        if eid in ("cowrie.login.failed", "cowrie.login.success"):
            now = time.time()
            attempts.append(now)
            while attempts and now - attempts[0] > SPIKE_WINDOW:
                attempts.popleft()
            if len(attempts) >= SPIKE_THRESHOLD and cooldown_ok("spike"):
                send(f"\U0001F4C8 Nárast útokov: {len(attempts)} pokusov o prihlásenie za posledných 10 minút")

        if eid == "cowrie.login.success":
            s.update(user=e.get("username"), pw=e.get("password"), ok=True)
        elif eid == "cowrie.command.input":
            s["cmds"].append(e.get("input") or "")
        elif eid == "cowrie.session.file_download":
            sha = e.get("shasum", "")
            source = e.get("url") or e.get("destfile") or e.get("outfile") or "príkaz v termináli"
            send(f"☣️ Útočník {ip} {flag(country(ip))} uložil súbor do pasce\n"
                 f"Zdroj: {source}\n"
                 f"SHA256: {sha or '?'}\n"
                 f"VirusTotal: {VT_URL}{sha}")
        elif eid == "cowrie.session.closed":
            s = sessions.pop(sid, None)
            if s and s["ok"] and cooldown_ok(("session", s["ip"])):
                cmds = s["cmds"]
                preview = "\n".join(f"$ {c[:120]}" for c in cmds[:10])
                more = f"\n… a ďalších {len(cmds) - 10}" if len(cmds) > 10 else ""
                cc = country(s["ip"])
                send(f"\U0001F513 Prihlásenie do pasce\n"
                     f"IP: {s['ip']} {flag(cc)} {cc}\n"
                     f"Účet: {s['user']} / {s['pw']}\n"
                     f"Príkazy: {len(cmds)}\n{preview}{more}")


if __name__ == "__main__":
    main()
