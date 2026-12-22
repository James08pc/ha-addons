"""Blind relay: stores and forwards ciphertext. It never holds a key that can read a message."""
import asyncio, hashlib, io, json, os, secrets, sqlite3, ssl, time

import segno
from aiohttp import web

import admin_ui

DATA = os.environ.get("DATA_DIR", "/data")
INVITE_TTL = 7 * 86400
MSG_TTL = 30 * 86400
QUEUE_MAX = 200 * 1024 * 1024  # bytes of ciphertext waiting per member
BODY_MAX = 24 * 1024 * 1024
BLOB_MAX = 65 * 1024 * 1024  # one encrypted video or document
BLOB_QUOTA = 500 * 1024 * 1024  # waiting on the server, per sender
INGRESS_IP = "172.30.32.2"

db = sqlite3.connect(os.path.join(DATA, "relay.db"))
db.executescript("""
PRAGMA journal_mode=WAL;
PRAGMA secure_delete=ON;
CREATE TABLE IF NOT EXISTS invites(token TEXT PRIMARY KEY, label TEXT, expires REAL);
CREATE TABLE IF NOT EXISTS members(id INTEGER PRIMARY KEY AUTOINCREMENT, pseudo TEXT, pseudo_key TEXT UNIQUE,
  pubkey TEXT, secret TEXT, label TEXT);
CREATE TABLE IF NOT EXISTS queue(seq INTEGER PRIMARY KEY AUTOINCREMENT, dest INTEGER, size INTEGER, created REAL, body TEXT);
CREATE TABLE IF NOT EXISTS blobs(id TEXT PRIMARY KEY, owner INTEGER, size INTEGER, created REAL);
CREATE TABLE IF NOT EXISTS blob_dest(id TEXT, dest INTEGER, PRIMARY KEY(id, dest));
""")
BLOBS = os.path.join(DATA, "blobs")
os.makedirs(BLOBS, exist_ok=True)
if "quiet" not in [c[1] for c in db.execute("PRAGMA table_info(queue)")]:
    db.execute("ALTER TABLE queue ADD COLUMN quiet INTEGER NOT NULL DEFAULT 0")  # upgrade from 1.0
if "admin" not in [c[1] for c in db.execute("PRAGMA table_info(members)")]:
    db.execute("ALTER TABLE members ADD COLUMN admin INTEGER NOT NULL DEFAULT 0")  # upgrade from 1.2
waiters: dict[int, set] = {}
seen: dict[int, float] = {}  # last time the app was open, in memory only
ONLINE_FOR = 60


def online(member_id):
    return time.time() - seen.get(member_id, 0) < ONLINE_FOR


def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()


def options():
    try:
        with open(os.path.join(DATA, "options.json")) as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


def wake(member_id=None):
    for mid, events in waiters.items():
        if member_id in (None, mid):
            for e in events:
                e.set()


def fail(status, code):
    return web.json_response({"error": code}, status=status, headers=CORS)


CORS = {
    "Access-Control-Allow-Origin": "https://app.local",
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
}


@web.middleware
async def api_errors(request, handler):
    if request.method == "OPTIONS":
        return web.Response(headers=CORS)
    try:
        response = await handler(request)
    except (KeyError, TypeError, ValueError, AttributeError):
        return fail(400, "bad_request")
    response.headers.update(CORS)
    return response


def auth(request):
    try:
        member_id, secret = request.headers["Authorization"].removeprefix("Bearer ").split(":", 1)
        row = db.execute("SELECT secret FROM members WHERE id=?", (int(member_id),)).fetchone()
    except (KeyError, ValueError):
        row = None
    if not row or not secrets.compare_digest(row[0], digest(secret)):
        raise web.HTTPUnauthorized(headers=CORS)
    return int(member_id)


async def join(request):
    data = await request.json()
    pseudo = " ".join(data["pseudo"].split())
    pubkey = data["pubkey"]
    if not 1 <= len(pseudo) <= 24 or not pseudo.isprintable():
        return fail(400, "bad_pseudo")
    if not isinstance(pubkey, str) or len(pubkey) > 200:
        return fail(400, "bad_key")
    token = digest(data["token"])
    secret = secrets.token_urlsafe(32)
    with db:
        invite = db.execute("SELECT label FROM invites WHERE token=? AND expires>?", (token, time.time())).fetchone()
        if not invite:
            return fail(403, "bad_invite")
        if db.execute("SELECT 1 FROM members WHERE pseudo_key=?", (pseudo.casefold(),)).fetchone():
            return fail(409, "pseudo_taken")  # invitation stays valid for another try
        member_id = db.execute("INSERT INTO members(pseudo,pseudo_key,pubkey,secret,label) VALUES(?,?,?,?,?)",
                               (pseudo, pseudo.casefold(), pubkey, digest(secret), invite[0])).lastrowid
        db.execute("DELETE FROM invites WHERE token=?", (token,))
    wake()
    return web.json_response({"id": member_id, "secret": secret, "pseudo": pseudo})


def members():
    return [{"id": i, "pseudo": p, "pubkey": k}
            for i, p, k in db.execute("SELECT id,pseudo,pubkey FROM members ORDER BY id")]


async def sync(request):
    """Long poll: returns as soon as there is a message or the member list differs from `v`."""
    me = auth(request)
    wait = min(float(request.query.get("wait", 0)), 50)
    known = request.query.get("v", "")
    after = int(request.query.get("after", 0))
    peek = "peek" in request.query  # background notifier: only wants to know that something arrived
    event = asyncio.Event()
    if not peek and "bg" not in request.query:  # bg: the phone fetches while the app is closed
        arrived = not online(me)
        seen[me] = time.time()
        if arrived:
            wake()
    waiters.setdefault(me, set()).add(event)
    try:
        deadline = time.monotonic() + wait
        while True:
            event.clear()
            auth(request)  # revoked while waiting
            left = deadline - time.monotonic()
            if peek:
                latest = db.execute("SELECT MAX(seq) FROM queue WHERE dest=? AND seq>? AND quiet=0", (me, after)).fetchone()[0]
                if latest or left <= 0:
                    return web.json_response({"latest": latest or after})
                try:
                    await asyncio.wait_for(event.wait(), left)
                except asyncio.TimeoutError:
                    pass
                continue
            people = members()
            here = [p["id"] for p in people if online(p["id"])]
            admin = is_admin(me)
            version = digest(json.dumps([people, here, admin]))[:16]
            rows, size = [], 0
            for seq, n, body in db.execute("SELECT seq,size,body FROM queue WHERE dest=? AND seq>? ORDER BY seq", (me, after)):
                rows.append({"seq": seq, **json.loads(body)})
                size += n
                if size > 8_000_000 or len(rows) >= 100:
                    break
            if rows or version != known or left <= 0:
                last = {i: int(t * 1000) for i, t in seen.items()}
                return web.json_response({"v": version, "members": people, "online": here, "seen": last, "admin": admin, "messages": rows})
            try:
                await asyncio.wait_for(event.wait(), left)
            except asyncio.TimeoutError:
                pass
    finally:
        waiters[me].discard(event)


def is_admin(member_id):
    return bool(db.execute("SELECT 1 FROM members WHERE id=? AND admin=1", (member_id,)).fetchone())


def new_invite(label):
    """Single-use invitation link, or None while public_url is not set. The token stays after '#': never sent to a server."""
    url = options().get("public_url", "").rstrip("/")
    if not url.startswith("https://"):
        return None
    token = secrets.token_urlsafe(32)
    with db:
        db.execute("INSERT INTO invites VALUES(?,?,?)", (digest(token), label, time.time() + INVITE_TTL))
    return f"{url}/join#t={token}"


async def invite(request):
    """An administrator invites someone from the app."""
    me = auth(request)
    if not is_admin(me):
        return fail(403, "not_admin")
    label = str((await request.json())["label"]).strip()[:40]
    pseudo = db.execute("SELECT pseudo FROM members WHERE id=?", (me,)).fetchone()[0]
    link = new_invite(f"{label or 'invité'} (par {pseudo})")
    return web.json_response({"link": link}) if link else fail(503, "no_public_url")


# opened by a phone's camera app: offers to open the app, or to get it first
JOIN_PAGE = """<!doctype html><html lang="fr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Invitation</title><style>body{margin:0;background:#0b0f14;color:#eaf1f8;font:18px/1.45 system-ui,sans-serif;text-align:center;padding:3rem 1.5rem}
a{display:block;margin:1rem auto;max-width:20rem;padding:1rem;border-radius:2rem;text-decoration:none;font-weight:700;background:#3df5b0;color:#04231a}
a+a{background:#151c25;color:#eaf1f8}</style><h1>Messagerie privée</h1><p>Vous êtes invité.</p>
<a href="APK">1. Installer l'application</a><a id="open" href="#">2. Ouvrir l'invitation</a><p>Android 9 ou plus récent.</p>
<script>const t=new URLSearchParams(location.hash.slice(1)).get("t");
if(t)document.getElementById("open").href="hamsg://join?u="+encodeURIComponent(location.origin)+"&t="+encodeURIComponent(t)</script>
""".replace("APK", "https://github.com/James08pc/ha-addons/raw/main/messagerie_app/Messagerie.apk")


async def join_page(request):
    return web.Response(text=JOIN_PAGE, content_type="text/html", headers={"Referrer-Policy": "no-referrer"})


async def send(request):
    me = auth(request)
    data = await request.json()
    mid, group, ts = str(data["mid"])[:64], bool(data["group"]), int(data["ts"])
    quiet = 1 if data.get("quiet") else 0  # receipts, typing, reactions: no notification
    skipped = []
    with db:
        for p in data["payloads"]:
            dest, salt, iv, ct = int(p["to"]), str(p["salt"]), str(p["iv"]), str(p["ct"])
            used = db.execute("SELECT COALESCE(SUM(size),0) FROM queue WHERE dest=?", (dest,)).fetchone()[0]
            if not db.execute("SELECT 1 FROM members WHERE id=?", (dest,)).fetchone() or used + len(ct) > QUEUE_MAX:
                skipped.append(dest)
                continue
            body = json.dumps({"from": me, "mid": mid, "group": group, "ts": ts, "salt": salt, "iv": iv, "ct": ct})
            db.execute("INSERT INTO queue(dest,size,created,body,quiet) VALUES(?,?,?,?,?)",
                       (dest, len(body), time.time(), body, quiet))
    for p in data["payloads"]:
        wake(int(p["to"]))
    return web.json_response({"skipped": skipped})


async def ack(request):
    me = auth(request)
    upto = int((await request.json())["upto"])
    with db:
        db.execute("DELETE FROM queue WHERE dest=? AND seq<=?", (me, upto))
    return web.json_response({})


def drop_blobs(where, args=()):
    """Forget the blobs matching `where`, then their files."""
    ids = [r[0] for r in db.execute(f"SELECT id FROM blobs WHERE {where}", args)]
    with db:
        for i in ids:
            db.execute("DELETE FROM blobs WHERE id=?", (i,))
            db.execute("DELETE FROM blob_dest WHERE id=?", (i,))
    for i in ids:
        try:
            os.remove(os.path.join(BLOBS, i))
        except FileNotFoundError:
            pass


RECEIVED = "id NOT IN (SELECT id FROM blob_dest)"  # every recipient has it


async def blob_put(request):
    """Stores one file, already encrypted by the sender, for the given recipients."""
    me = auth(request)
    dests = {int(d) for d in request.query["to"].split(",")}
    used = db.execute("SELECT COALESCE(SUM(size),0) FROM blobs WHERE owner=?", (me,)).fetchone()[0]
    if (request.content_length or 0) > BLOB_MAX or used > BLOB_QUOTA:
        return fail(413, "too_big")
    blob_id, size = secrets.token_hex(16), 0
    path = os.path.join(BLOBS, blob_id)
    try:
        with open(path, "wb") as f:
            async for chunk in request.content.iter_chunked(262144):
                size += len(chunk)
                if size > BLOB_MAX:
                    raise ValueError
                f.write(chunk)
        with db:
            db.execute("INSERT INTO blobs VALUES(?,?,?,?)", (blob_id, me, size, time.time()))
            db.executemany("INSERT INTO blob_dest VALUES(?,?)", [(blob_id, d) for d in dests])
    except BaseException:  # also when the phone disconnects halfway
        os.remove(path)
        raise
    return web.json_response({"id": blob_id})


async def blob_get(request):
    me, blob_id = auth(request), request.query["id"]
    if not db.execute("SELECT 1 FROM blob_dest WHERE id=? AND dest=?", (blob_id, me)).fetchone():
        return fail(404, "gone")
    return web.FileResponse(os.path.join(BLOBS, blob_id), headers={"Content-Type": "application/octet-stream"})


async def blob_done(request):
    me = auth(request)
    blob_id = str((await request.json())["id"])
    with db:
        db.execute("DELETE FROM blob_dest WHERE id=? AND dest=?", (blob_id, me))
    drop_blobs(f"id=? AND {RECEIVED}", (blob_id,))
    return web.json_response({})


def remove_member(member_id):
    with db:
        db.execute("DELETE FROM members WHERE id=?", (member_id,))
        db.execute("DELETE FROM queue WHERE dest=?", (member_id,))
        db.execute("DELETE FROM blob_dest WHERE dest=?", (member_id,))
    drop_blobs(f"owner=? OR {RECEIVED}", (member_id,))
    wake()


async def away(request):
    """The app went to the background."""
    me = auth(request)
    seen[me] = time.time() - ONLINE_FOR
    wake()
    return web.json_response({})


async def leave(request):
    remove_member(auth(request))
    return web.json_response({})


# ---- admin page, reachable only through Home Assistant ingress ----

@web.middleware
async def ingress_only(request, handler):
    if request.remote != os.environ.get("INGRESS_IP", INGRESS_IP):
        raise web.HTTPForbidden()
    return await handler(request)


def admin_page(notice="", qr=None):
    now = time.time()
    people = db.execute("SELECT id,pseudo,label,admin FROM members ORDER BY id").fetchall()
    invites = [(t, label, max(1, round((expires - now) / 86400)))
               for t, label, expires in db.execute("SELECT token,label,expires FROM invites WHERE expires>?", (now,))]
    text = admin_ui.render(people, invites, bool(options().get("public_url")), notice, qr)
    return web.Response(text=text, content_type="text/html", headers={"Cache-Control": "no-store"})


async def admin_index(request):
    return admin_page()


async def admin_invite(request):
    label = (await request.post())["label"].strip()[:40]
    link = new_invite(label)
    if not link:
        return admin_page("« public_url » doit commencer par https://")
    svg = io.BytesIO()
    segno.make(link, error="m").save(svg, kind="svg", scale=6, border=4, xmldecl=False, omitsize=True)
    return admin_page(qr=(label, svg.getvalue().decode()))


async def admin_revoke(request):
    remove_member(int((await request.post())["id"]))
    return admin_page()


async def admin_role(request):
    with db:
        db.execute("UPDATE members SET admin=1-admin WHERE id=?", (int((await request.post())["id"]),))
    wake()
    return admin_page()


async def admin_cancel(request):
    with db:
        db.execute("DELETE FROM invites WHERE token=?", ((await request.post())["token"],))
    return admin_page()


def api_app():
    app = web.Application(middlewares=[api_errors], client_max_size=BODY_MAX)
    app.add_routes([web.post("/api/join", join), web.get("/api/sync", sync), web.post("/api/send", send),
                    web.post("/api/ack", ack), web.post("/api/leave", leave), web.post("/api/away", away),
                    web.post("/api/invite", invite), web.post("/api/blob", blob_put), web.get("/api/blob", blob_get),
                    web.post("/api/blobdone", blob_done), web.get("/join", join_page),
                    web.route("OPTIONS", "/api/{name}", leave)])  # answered by the middleware
    return app


def admin_app():
    app = web.Application(middlewares=[ingress_only])
    app.add_routes([web.get("/", admin_index), web.post("/invite", admin_invite),
                    web.post("/revoke", admin_revoke), web.post("/cancel", admin_cancel),
                    web.post("/role", admin_role)])
    return app


async def purge():
    while True:
        with db:
            db.execute("DELETE FROM queue WHERE created<?", (time.time() - MSG_TTL,))
            db.execute("DELETE FROM invites WHERE expires<?", (time.time(),))
        drop_blobs("created<?", (time.time() - MSG_TTL,))
        await asyncio.sleep(3600)


async def main():
    opts = options()
    known = {r[0] for r in db.execute("SELECT id FROM blobs")}
    for name in set(os.listdir(BLOBS)) - known:  # upload cut by a restart
        os.remove(os.path.join(BLOBS, name))
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(os.path.join(os.environ.get("SSL_DIR", "/ssl"), opts.get("certfile", "fullchain.pem")),
                            os.path.join(os.environ.get("SSL_DIR", "/ssl"), opts.get("keyfile", "privkey.pem")))
    for app, port, tls in ((api_app(), 8765, context), (admin_app(), 8099, None)):
        runner = web.AppRunner(app, access_log=None)
        await runner.setup()
        await web.TCPSite(runner, "0.0.0.0", port, ssl_context=tls).start()
    print("Messagerie prête", flush=True)
    # ponytail: the certificate is read at start; restart the add-on after renewal (run.sh does it daily).
    await asyncio.wait_for(purge(), 86400)


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except asyncio.TimeoutError:
        pass  # daily restart, reloads the certificate
