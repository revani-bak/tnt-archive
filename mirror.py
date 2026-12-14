import functools, glob, hashlib, html, json, os, posixpath, re, shutil, sys, time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit, urlunsplit, unquote, quote
from zoneinfo import ZoneInfo
import requests
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
 
requests.utils.default_user_agent = lambda *a: "tnt-archive (+https://github.com/revani-bak/tnt-archive)"
 
BASE = os.getenv("BASE", "http://tnt.etf.rs/")
HOSTS = {urlsplit(BASE).netloc, "tnt.etf.bg.ac.rs"}
LOGINS = json.loads(os.getenv("PASSWORDS") or "{}")   # {"~course/folder/": "user:password"}
MAX_FILE, MAX_SITE = 95 * 1024**2, 1000 * 1024**2
DEADLINE = time.time() + 60 * int(os.getenv("MAX_MINUTES", "300"))
LINK = re.compile(r'''(\b(?:href|src|background|poster|data)\s*=\s*|url\(\s*|;\s*url=)("[^"]*"|'[^']*'|[^\s>"')]+)''', re.I)
BASETAG = re.compile(r'''<base\b[^>]*?href\s*=\s*["']?([^"'\s>]+)[^>]*>''', re.I)
ASSET = re.compile(r"\.(css|js|png|jpe?g|gif|svg|ico)$", re.I)
 
@functools.lru_cache(None)
def key(password, salt):
    return AESGCM(hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600000, 32))
 
def seal(data, password, site):
    salt, iv = hashlib.sha256(site.encode()).digest()[:16], os.urandom(12)
    return salt + iv + key(password, salt).encrypt(iv, data, None)
 
def login(url):
    path = unquote(urlsplit(url).path).lstrip("/")
    hits = [p for p in LOGINS if path.startswith(p)]
    return tuple(LOGINS[max(hits, key=len)].split(":", 1)) if hits else None
 
def load(folder, rec):
    data = open(f"{folder}/{rec['file']}", "rb").read()
    if rec["locked"]:
        data = key(login(rec["auth"])[1], data[:16]).decrypt(data[16:28], data[28:], None)
    return data
 
def owner(url):
    first = (unquote(urlsplit(url).path).split("/") + [""])[1]
    return first[1:] if re.fullmatch(r"~[\w.-]+", first) else "main"
 
def home(site):
    return BASE if site == "main" else f"{BASE}~{site}/"
 
def norm(link, parent):
    try:
        u = urlsplit(urljoin(parent, html.unescape(link).strip()))
    except ValueError:
        return None
    if u.scheme not in ("http", "https") or u.netloc.lower() not in HOSTS or re.match(r"C=[NMSD]", u.query):
        return None
    b = urlsplit(BASE)
    return urlunsplit((b.scheme, b.netloc, quote(unquote(u.path or "/"), safe="/~"), u.query, ""))
 
def local_path(url, ctype):
    u = urlsplit(url)
    parts = [p for p in unquote(u.path).split("/") if p not in ("", ".", "..")]
    if u.path.endswith("/") or not parts:
        parts.append("index.html")
    if u.query:
        parts[-1] += "@" + hashlib.md5(u.query.encode()).hexdigest()[:8]
    if "html" in ctype and not parts[-1].lower().endswith((".html", ".htm")):
        parts[-1] += ".html"
    return "/".join((["main"] if owner(url) == "main" else []) + parts)
 
def decode(data, ctype):
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        m = re.search(r'charset=["\']?([\w-]+)', ctype + " " + data[:3000].decode("latin1"))
        try:
            return data.decode(m.group(1) if m else "cp1250", "replace")
        except LookupError:
            return data.decode("cp1250", "replace")
 
def is_text(rec):
    return "html" in rec["type"] or "css" in rec["type"]
 
def fetch(site, folder, url, old):
    """Return (url, record or None, reached). Failures keep the previous copy."""
    have = bool(old) and os.path.exists(f"{folder}/{old['file']}")
    if have and old["locked"]:
        try:
            load(folder, old)
        except Exception:          # password changed or removed: download again
            have = False
    keep = old if have else None
    if time.time() > DEADLINE:
        return url, keep, False
    head = {}
    if have:
        if old["etag"]: head["If-None-Match"] = old["etag"]
        if old["modified"]: head["If-Modified-Since"] = old["modified"]
    try:
        opts = dict(timeout=(30, 300), stream=True)
        r, cred = requests.get(url, headers=head, **opts), None
        if r.status_code == 401 and (cred := login(url)):
            r.close()
            r = requests.get(url, headers=head if have and old["locked"] else {}, auth=cred, **opts)
        with r:
            if r.status_code == 304:
                return url, old, True
            if r.status_code in (401, 403, 404, 410):
                return url, None, True
            r.raise_for_status()
            final = norm(r.url, url)
            if not final or int(r.headers.get("Content-Length", 0)) > MAX_FILE:
                return url, None, True
            data = bytearray()
            for chunk in r.iter_content(1 << 16):
                data += chunk
                if len(data) > MAX_FILE:
                    return url, None, True
            data = bytes(data)
            name = hashlib.sha1(url.encode()).hexdigest()
            with open(f"{folder}/{name}", "wb") as f:
                f.write(seal(data, cred[1], site) if cred else data)
            return url, {"file": name, "final": final, "auth": url, "locked": bool(cred),
                         "sha": hashlib.sha256(data).hexdigest(),
                         "type": r.headers.get("Content-Type", ""),
                         "etag": r.headers.get("ETag"),
                         "modified": r.headers.get("Last-Modified")}, True
    except (requests.RequestException, OSError) as e:
        print("FAILED", url, type(e).__name__, flush=True)
        return url, keep, False
 
def read_states():
    return {p.split(os.sep)[1]: json.load(open(p)) for p in glob.glob("data/*/state.json")}
 
def crawl(site):
    folder = f"data/{site}"
    os.makedirs(folder, exist_ok=True)
    old = read_states().get(site, {"files": {}})
    start = home(site)
    queue = list(dict.fromkeys([start] + [u for p in LOGINS if owner(u := urljoin(BASE, p)) == site]))
    seen, found, others, failed, ok = set(queue), {}, set(), 0, False
    with ThreadPoolExecutor(2) as pool:
        while queue:
            nxt = []
            for url, rec, reached in pool.map(lambda u: fetch(site, folder, u, old["files"].get(u)), queue):
                failed += not reached
                ok |= url == start and reached and bool(rec)
                if not rec:
                    continue
                found[url] = rec
                if not is_text(rec):
                    continue
                text = decode(load(folder, rec), rec["type"])
                m = BASETAG.search(text)
                parent = urljoin(rec["final"], m.group(1)) if m else rec["final"]
                for _, value in LINK.findall(text):
                    link = norm(value.strip("\"'"), parent)
                    if not link:
                        continue
                    others.add(owner(link))
                    mine = owner(link) == site or (owner(link) == "main" and ASSET.search(urlsplit(link).path))
                    if mine and link not in seen:
                        seen.add(link)
                        nxt.append(link)
            queue = nxt
            print(f"{site}: {len(found)} files, {len(queue)} queued", flush=True)
    if not found:
        sys.exit(f"{site}: nothing downloaded; keeping the previous copy")
    now = int(time.time())
    same = {u: r["sha"] for u, r in found.items()} == {u: r["sha"] for u, r in old["files"].items()}
    json.dump({"files": found, "failed": failed, "discovered": sorted(others),
               "changed": old.get("changed") if same else now,
               "checked": now if ok else old.get("checked")}, open(f"{folder}/state.json", "w"))
    used = {r["file"] for r in found.values()} | {"state.json", ".git"}
    for f in os.listdir(folder):
        if f not in used:
            os.remove(f"{folder}/{f}")
 
def names():
    """sites.txt lines: "course = Displayed name | daily" (name and schedule optional)."""
    out = {}
    for line in open("sites.txt", encoding="utf-8-sig"):
        line = line.strip()
        if line and not line.startswith("#"):
            line, _, auto = line.partition("|")
            site, _, name = line.partition("=")
            auto = auto.strip().lower()
            if auto not in ("", "6h", "12h", "daily", "weekly"):
                sys.exit(f"sites.txt: use 6h, 12h, daily or weekly, not '{auto}'")
            out[site.strip().strip("/").lstrip("~")] = name.strip(), auto
    return out
 
def all_sites():
    listed = list(names())
    states = read_states()
    found = [s for st in states.values() for s in st["discovered"]]
    return sorted(set(["main"] + listed + found + list(states)), key=lambda s: (s != "main", s))
 
def when(t):
    return datetime.fromtimestamp(t, ZoneInfo("Europe/Belgrade")).strftime("%d.%m.%Y. %H:%M") if t else "never"
 
def readme():
    """README.md as HTML: headings, paragraphs, bold and links."""
    if not os.path.exists("README.md"):
        return ""
    out = ""
    for block in re.split(r"\n\s*\n", open("README.md", encoding="utf-8-sig").read().strip()):
        t = html.escape(block.strip())
        t = re.sub(r"\[([^\]]+)\]\((https?://[^)\s]+)\)", r'<a href="\2">\1</a>', t)
        t = re.sub(r"\*\*\*(.+?)\*\*\*", r"<b><i>\1</i></b>", t)
        t = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", t)
        h = re.fullmatch(r"(#{1,6})\s+(.*)", t)
        out += f"<h{len(h[1])}>{h[2]}</h{len(h[1])}>" if h else f"<p>{t}</p>"
    return out
 
LABELS = {"6h": "every 6 h", "12h": "every 12 h", "daily": "daily", "weekly": "Mondays"}
 
def at(hour):
    t = datetime.now(timezone.utc).replace(hour=hour, minute=17)
    return t.astimezone(ZoneInfo("Europe/Belgrade")).strftime("%H:%M")
 
def due():
    """Which markings the cron line that started this run covers."""
    hour = (os.getenv("CRON", "").split() + ["", ""])[1]
    out = {"6h"}
    if hour in ("1", "13"):
        out.add("12h")
    if hour == "1":
        out.add("daily")
        if datetime.now(timezone.utc).weekday() == 0:
            out.add("weekly")
    return out
 
def build():
    shutil.rmtree("public", ignore_errors=True)
    os.makedirs("public")
    states, paths = read_states(), {}
    for st in states.values():
        for url, r in st["files"].items():
            paths[url] = local_path(r["final"], r["type"]), r["locked"]
            paths.setdefault(r["final"], paths[url])
    for site, st in states.items():
        for url, rec in st["files"].items():
            path, locked = paths[url]
            try:
                data = load(f"data/{site}", rec)
            except Exception:
                print("Cannot unlock a file in", site)
                continue
            if is_text(rec):
                text, parent = decode(data, rec["type"]), rec["final"]
                if m := BASETAG.search(text):
                    parent, text = urljoin(parent, m.group(1)), BASETAG.sub("", text)
                start = "." if locked else posixpath.dirname(path) or "."
                def fix(m):
                    value = m.group(2).strip("\"'")
                    target = norm(value, parent)
                    if not target or value.startswith("#"):
                        return m.group(0)
                    frag = urlsplit(html.unescape(value)).fragment
                    if target in paths:
                        to, shut = paths[target]
                        new = quote(posixpath.relpath("unlock.html" if shut else to, start), safe="/~.")
                        frag = quote(to, safe="/~") if shut else frag
                    else:
                        new = target
                    return f'{m.group(1)}"{html.escape(new + ("#" + frag if frag else ""))}"'
                text = LINK.sub(fix, text)
                data = re.sub(r'(charset=["\']?)[\w-]+', r'\1utf-8', text, flags=re.I).encode()
            if locked:
                data = seal(data, login(rec["auth"])[1], site)
            dest = f"public/{path}" + (".enc" if locked else "")
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            open(dest, "wb").write(data)
    rows = ""
    titles = names()
    for s in all_sites():
        st = states.get(s, {})
        to, shut = paths.get(home(s), (None, False))
        link = home(s) if not to else ("unlock.html#" + to if shut else quote(to, safe="/~"))
        code = f'<a href="{html.escape(link)}">{html.escape(s)}</a>' if st else html.escape(s)
        note = f" ({st['failed']} failed)" if st.get("failed") else ""
        rows += (f'<tr><td>{html.escape(titles.get(s, ("", ""))[0] or "—")}<td>{code}<td>{LABELS.get(titles.get(s, ("", ""))[1], "manual only")}<td>{when(st.get("changed"))}'
                 f'<td>{when(st.get("checked"))}{note}')
    open("public/index.html", "w", encoding="utf-8").write(
        '<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
        '<title>TNT archive</title><style>:root{color-scheme:light dark}body{font:16px sans-serif;max-width:50em;'
        'margin:2em auto;padding:0 1em}table{width:100%;border-collapse:collapse}td,th{padding:.5em;'
        'text-align:left;border-bottom:1px solid #8886}</style>' + (readme() or '<h1>TNT archive</h1>') +
        f'<p>Automatic fetches, Belgrade time: daily and Mondays around {at(1)}; every 12 h also {at(13)}; every 6 h also {at(7)} and {at(19)}.</p>'
        f'<table><tr><th>Name<th>Site<th>Automatic fetch<th>Content changed<th>Last checked{rows}</table>')
    shutil.copy("unlock.html", "public/unlock.html")
    total = sum(os.path.getsize(p) for p in glob.glob("public/**", recursive=True) if os.path.isfile(p))
    print(f"Built {total / 1024**2:.0f} MB")
    if total > MAX_SITE:
        sys.exit("Over the GitHub Pages size limit; not publishing.")
 
if __name__ == "__main__":
    cmd, arg = sys.argv[1], (sys.argv[2:] or ["all"])[0].strip().lstrip("~") or "all"
    if not re.fullmatch(r"[\w.-]+", arg):
        sys.exit("Bad site name")
    if cmd == "list":
        if arg == "scheduled":
            sites = [s for s, (_, a) in names().items() if a in due()]
        else:
            sites = all_sites() if arg == "all" else [] if arg == "publish" else [arg]
        print(json.dumps(sites))
    elif cmd == "fetch":
        crawl(arg)
    else:
        build()
 
