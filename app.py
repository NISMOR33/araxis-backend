# AraxisLauncher — Backend v4
# Flask + SQLite + Stripe + XP + Friends + Admin complet

from flask import Flask, request, jsonify
from flask_cors import CORS
import sqlite3, bcrypt, jwt, uuid, datetime, secrets, os
import stripe

app  = Flask(__name__)
CORS(app)

SECRET_KEY     = os.environ.get("SECRET_KEY",            secrets.token_hex(32))
STRIPE_KEY     = os.environ.get("STRIPE_SECRET_KEY",     "")
STRIPE_WEBHOOK = os.environ.get("STRIPE_WEBHOOK_SECRET", "")
ADMIN_KEY      = os.environ.get("ADMIN_KEY",             "ARAXIS-ADMIN-X7K2-M9P4-Q3N8-W5R1-T6Y0")
BASE_URL       = os.environ.get("BASE_URL",              "http://localhost:5000")
DB_PATH        = os.path.join(os.path.dirname(os.path.abspath(__file__)), "araxis.db")

if STRIPE_KEY:
    stripe.api_key = STRIPE_KEY

PLANS = {
    "weekly":   {"days": 7,     "price_cents": 300,   "label": "Semaine — 3,00€"},
    "monthly":  {"days": 30,    "price_cents": 1000,  "label": "Mensuel — 10,00€"},
    "lifetime": {"days": 36500, "price_cents": 2500,  "label": "À vie — 25,00€"},
}

LEVELS = [
    {"level":1,  "xp":0,     "title":"Novice"},
    {"level":2,  "xp":100,   "title":"Débutant"},
    {"level":3,  "xp":250,   "title":"Apprenti"},
    {"level":4,  "xp":500,   "title":"Initié"},
    {"level":5,  "xp":1000,  "title":"Confirmé"},
    {"level":6,  "xp":2000,  "title":"Avancé"},
    {"level":7,  "xp":3500,  "title":"Expert"},
    {"level":8,  "xp":5000,  "title":"Maître"},
    {"level":9,  "xp":7500,  "title":"Élite"},
    {"level":10, "xp":10000, "title":"Légende"},
]

def get_level_info(xp):
    cur = LEVELS[0]
    for lvl in LEVELS:
        if xp >= lvl["xp"]: cur = lvl
        else: break
    idx      = LEVELS.index(cur)
    nxt      = LEVELS[idx+1] if idx+1 < len(LEVELS) else None
    xp_prog  = xp - cur["xp"]
    xp_need  = (nxt["xp"] - cur["xp"]) if nxt else 0
    return {
        "level":       cur["level"],
        "title":       cur["title"],
        "xp":          xp,
        "xp_progress": xp_prog,
        "xp_needed":   xp_need,
        "next_title":  nxt["title"] if nxt else "MAX",
        "is_max":      nxt is None,
    }

# ── DB ───────────────────────────────────────────────────────────────────────────
def get_db():
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    return c

def init_db():
    with get_db() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id             TEXT PRIMARY KEY,
            email          TEXT UNIQUE,
            username       TEXT UNIQUE NOT NULL,
            password       TEXT NOT NULL,
            role           TEXT DEFAULT 'user',
            banned         INTEGER DEFAULT 0,
            created_at     TEXT DEFAULT (datetime('now')),
            xp             INTEGER DEFAULT 0,
            total_sessions INTEGER DEFAULT 0,
            total_minutes  INTEGER DEFAULT 0,
            remember_token TEXT
        );
        CREATE TABLE IF NOT EXISTS subscriptions (
            id         TEXT PRIMARY KEY,
            user_id    TEXT NOT NULL,
            plan       TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            active     INTEGER DEFAULT 1,
            payment_id TEXT
        );
        CREATE TABLE IF NOT EXISTS activation_codes (
            id         TEXT PRIMARY KEY,
            code       TEXT UNIQUE NOT NULL,
            plan       TEXT NOT NULL,
            uses       INTEGER DEFAULT 0,
            max_uses   INTEGER DEFAULT 1,
            created_by TEXT,
            created_at TEXT DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS friends (
            id        TEXT PRIMARY KEY,
            from_user TEXT NOT NULL,
            to_user   TEXT NOT NULL,
            status    TEXT DEFAULT 'pending',
            created_at TEXT DEFAULT (datetime('now')),
            UNIQUE(from_user, to_user)
        );
        CREATE TABLE IF NOT EXISTS logs (
            id      TEXT PRIMARY KEY,
            user_id TEXT,
            action  TEXT,
            details TEXT,
            ip      TEXT,
            ts      TEXT DEFAULT (datetime('now'))
        );
        CREATE TABLE IF NOT EXISTS sessions (
            id         TEXT PRIMARY KEY,
            user_id    TEXT NOT NULL,
            started_at TEXT DEFAULT (datetime('now')),
            ended_at   TEXT,
            minutes    INTEGER DEFAULT 0
        );
        """)
        # Admin par défaut
        try:
            uid = str(uuid.uuid4())
            pw  = bcrypt.hashpw(b"admin123", bcrypt.gensalt()).decode()
            con.execute(
                "INSERT INTO users (id,email,username,password,role) VALUES (?,?,?,?,?)",
                (uid, "admin@araxis.local", "admin", pw, "admin")
            )
            con.commit()
        except Exception:
            pass

init_db()

# ── HELPERS ──────────────────────────────────────────────────────────────────────
def make_token(uid):
    exp = datetime.datetime.utcnow() + datetime.timedelta(hours=24)
    return jwt.encode({"user_id": uid, "exp": exp}, SECRET_KEY, algorithm="HS256")

def decode_token(token):
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=["HS256"])["user_id"]
    except:
        return None

def get_user(uid):
    with get_db() as con:
        r = con.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    return dict(r) if r else None

def active_sub(uid):
    with get_db() as con:
        r = con.execute("""
            SELECT * FROM subscriptions
            WHERE user_id=? AND active=1 AND expires_at > datetime('now')
            ORDER BY expires_at DESC LIMIT 1
        """, (uid,)).fetchone()
    return dict(r) if r else None

def sub_info(sub):
    if not sub: return None
    exp   = datetime.datetime.fromisoformat(sub["expires_at"])
    delta = exp - datetime.datetime.utcnow()
    secs  = int(delta.total_seconds())
    return {
        "plan":       sub["plan"],
        "expires_at": sub["expires_at"],
        "days":       max(secs//86400, 0),
        "hours":      max((secs%86400)//3600, 0),
        "mins":       max((secs%3600)//60, 0),
        "active":     secs > 0,
    }

def log_it(uid, action, details="", ip=""):
    with get_db() as con:
        con.execute("INSERT INTO logs (id,user_id,action,details,ip) VALUES (?,?,?,?,?)",
                    (str(uuid.uuid4()), uid, action, details, ip))
        con.commit()

def add_xp(uid, amount, reason=""):
    with get_db() as con:
        con.execute("UPDATE users SET xp=xp+? WHERE id=?", (amount, uid))
        con.commit()

def build_user(u):
    sub = active_sub(u["id"])
    lvl = get_level_info(u.get("xp", 0))
    return {
        "id":             u["id"],
        "username":       u["username"],
        "email":          u.get("email") or "",
        "role":           u["role"],
        "xp":             u.get("xp", 0),
        "level":          lvl,
        "total_sessions": u.get("total_sessions", 0),
        "total_minutes":  u.get("total_minutes", 0),
        "subscription":   sub_info(sub),
    }

def auth_required(f):
    from functools import wraps
    @wraps(f)
    def w(*a, **kw):
        token = request.headers.get("Authorization","").replace("Bearer ","")
        uid   = decode_token(token)
        if not uid: return jsonify({"error":"Token invalide"}), 401
        user  = get_user(uid)
        if not user: return jsonify({"error":"Introuvable"}), 401
        if user["banned"]: return jsonify({"error":"Compte banni"}), 403
        return f(user, *a, **kw)
    return w

def admin_required(f):
    from functools import wraps
    @wraps(f)
    def w(*a, **kw):
        token = request.headers.get("Authorization","").replace("Bearer ","")
        uid   = decode_token(token)
        if not uid: return jsonify({"error":"Non autorisé"}), 401
        user  = get_user(uid)
        if not user or user["role"] != "admin":
            return jsonify({"error":"Accès refusé"}), 403
        return f(user, *a, **kw)
    return w

# ── AUTH ─────────────────────────────────────────────────────────────────────────
@app.post("/api/register")
def register():
    d  = request.json or {}
    un = d.get("username","").strip()
    em = (d.get("email","").strip().lower()) or None
    pw = d.get("password","")
    if not un or len(pw) < 6:
        return jsonify({"error":"Pseudo requis + mot de passe 6 caractères min."}), 400
    if len(un) < 3 or len(un) > 20:
        return jsonify({"error":"Pseudo : 3 à 20 caractères"}), 400
    h   = bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode()
    uid = str(uuid.uuid4())
    try:
        with get_db() as con:
            con.execute("INSERT INTO users (id,email,username,password) VALUES (?,?,?,?)",
                        (uid, em, un, h))
            con.commit()
        log_it(uid, "REGISTER", un, request.remote_addr)
        return jsonify({"token": make_token(uid), "user": build_user(get_user(uid))})
    except sqlite3.IntegrityError as e:
        if "username" in str(e):
            return jsonify({"error":"Ce pseudo est déjà pris"}), 409
        return jsonify({"error":"Cet email est déjà utilisé"}), 409

@app.post("/api/login")
def login():
    d        = request.json or {}
    login_id = d.get("login","").strip()
    pw       = d.get("password","")
    remember = d.get("remember", False)
    with get_db() as con:
        row = con.execute(
            "SELECT * FROM users WHERE username=? OR (email IS NOT NULL AND email=?)",
            (login_id, login_id.lower())
        ).fetchone()
    if not row:
        return jsonify({"error":"Identifiant ou mot de passe incorrect"}), 401
    user = dict(row)
    if user["banned"]:
        return jsonify({"error":"Compte banni"}), 403
    if not bcrypt.checkpw(pw.encode(), user["password"].encode()):
        log_it(user["id"], "LOGIN_FAIL", "", request.remote_addr)
        return jsonify({"error":"Identifiant ou mot de passe incorrect"}), 401
    log_it(user["id"], "LOGIN", user["username"], request.remote_addr)
    rem_token = None
    if remember:
        rem_token = secrets.token_hex(32)
        with get_db() as con:
            con.execute("UPDATE users SET remember_token=? WHERE id=?", (rem_token, user["id"]))
            con.commit()
    return jsonify({
        "token":          make_token(user["id"]),
        "remember_token": rem_token,
        "user":           build_user(user),
        "subscription":   sub_info(active_sub(user["id"])),
    })

@app.post("/api/login/remember")
def login_remember():
    token = (request.json or {}).get("remember_token","")
    if not token: return jsonify({"error":"Token manquant"}), 400
    with get_db() as con:
        row = con.execute("SELECT * FROM users WHERE remember_token=?", (token,)).fetchone()
    if not row: return jsonify({"error":"Token invalide"}), 401
    user = dict(row)
    if user["banned"]: return jsonify({"error":"Compte banni"}), 403
    return jsonify({
        "token":        make_token(user["id"]),
        "user":         build_user(user),
        "subscription": sub_info(active_sub(user["id"])),
    })

@app.post("/api/admin/login")
def admin_login():
    """Connexion directe avec la clé admin (bouton ! dans le launcher)"""
    key = (request.json or {}).get("key","").strip()
    if key != ADMIN_KEY:
        return jsonify({"error":"Clé admin incorrecte"}), 401
    with get_db() as con:
        row = con.execute("SELECT * FROM users WHERE role='admin' LIMIT 1").fetchone()
    if not row:
        return jsonify({"error":"Aucun compte admin trouvé"}), 404
    user = dict(row)
    log_it(user["id"], "ADMIN_KEY_LOGIN", "", request.remote_addr)
    return jsonify({
        "token":        make_token(user["id"]),
        "user":         build_user(user),
        "subscription": sub_info(active_sub(user["id"])),
    })

@app.get("/api/me")
@auth_required
def me(u):
    return jsonify({"user": build_user(u), "subscription": sub_info(active_sub(u["id"]))})

# ── SESSIONS / XP ────────────────────────────────────────────────────────────────
@app.post("/api/session/start")
@auth_required
def session_start(u):
    sid = str(uuid.uuid4())
    with get_db() as con:
        con.execute("INSERT INTO sessions (id,user_id) VALUES (?,?)", (sid, u["id"]))
        con.execute("UPDATE users SET total_sessions=total_sessions+1 WHERE id=?", (u["id"],))
        con.commit()
    add_xp(u["id"], 10, "Lancement")
    return jsonify({"session_id": sid})

@app.post("/api/session/end")
@auth_required
def session_end(u):
    d    = request.json or {}
    sid  = d.get("session_id","")
    mins = max(int(d.get("minutes",0)), 0)
    with get_db() as con:
        con.execute("UPDATE sessions SET ended_at=datetime('now'),minutes=? WHERE id=? AND user_id=?",
                    (mins, sid, u["id"]))
        con.execute("UPDATE users SET total_minutes=total_minutes+? WHERE id=?", (mins, u["id"]))
        con.commit()
    if mins > 0:
        add_xp(u["id"], mins*2, f"{mins} min session")
    return jsonify({"ok": True})

# ── SUBSCRIPTION ─────────────────────────────────────────────────────────────────
@app.post("/api/subscription/verify")
@auth_required
def verify(u):
    sub = active_sub(u["id"])
    log_it(u["id"], "LAUNCH_VERIFY", "", request.remote_addr)
    if sub:
        return jsonify({"authorized": True, "subscription": sub_info(sub)})
    return jsonify({"authorized": False, "message": "Abonnement inactif"}), 403

@app.post("/api/activate")
@auth_required
def activate(u):
    code = (request.json or {}).get("code","").strip().upper()
    with get_db() as con:
        ac = con.execute(
            "SELECT * FROM activation_codes WHERE code=? AND uses < max_uses", (code,)
        ).fetchone()
        if not ac:
            return jsonify({"error":"Code invalide ou déjà utilisé"}), 400
        ac   = dict(ac)
        days = PLANS.get(ac["plan"], {}).get("days", 30)
        exp  = (datetime.datetime.utcnow() + datetime.timedelta(days=days)).isoformat()
        con.execute("INSERT INTO subscriptions (id,user_id,plan,expires_at,payment_id) VALUES (?,?,?,?,?)",
                    (str(uuid.uuid4()), u["id"], ac["plan"], exp, f"code:{code}"))
        con.execute("UPDATE activation_codes SET uses=uses+1 WHERE id=?", (ac["id"],))
        con.commit()
    add_xp(u["id"], 50, f"Activation {ac['plan']}")
    log_it(u["id"], "ACTIVATED", code, request.remote_addr)
    return jsonify({"message": "Abonnement activé !", "plan": ac["plan"], "expires_at": exp})

# ── STRIPE ───────────────────────────────────────────────────────────────────────
@app.post("/api/payment/create")
@auth_required
def payment_create(u):
    if not STRIPE_KEY:
        return jsonify({"error":"Paiement non configuré — contactez l'admin"}), 503
    plan = (request.json or {}).get("plan","monthly")
    if plan not in PLANS:
        return jsonify({"error":"Plan invalide"}), 400
    p = PLANS[plan]
    try:
        session = stripe.checkout.Session.create(
            payment_method_types=["card"],
            line_items=[{
                "price_data": {
                    "currency": "eur",
                    "product_data": {"name": f"Araxis — {p['label']}"},
                    "unit_amount": p["price_cents"],
                },
                "quantity": 1,
            }],
            mode="payment",
            success_url=f"{BASE_URL}/api/payment/success?session_id={{CHECKOUT_SESSION_ID}}&user_id={u['id']}&plan={plan}",
            cancel_url=f"{BASE_URL}/api/payment/cancel",
            metadata={"user_id": u["id"], "plan": plan},
        )
        return jsonify({"url": session.url})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.get("/api/payment/success")
def payment_success():
    user_id    = request.args.get("user_id","")
    plan       = request.args.get("plan","monthly")
    session_id = request.args.get("session_id","")
    days = PLANS.get(plan,{}).get("days",30)
    exp  = (datetime.datetime.utcnow() + datetime.timedelta(days=days)).isoformat()
    with get_db() as con:
        existing = con.execute("SELECT id FROM subscriptions WHERE payment_id=?", (session_id,)).fetchone()
        if not existing:
            con.execute("INSERT INTO subscriptions (id,user_id,plan,expires_at,payment_id) VALUES (?,?,?,?,?)",
                        (str(uuid.uuid4()), user_id, plan, exp, session_id))
            con.commit()
            add_xp(user_id, 50, f"Achat {plan}")
            log_it(user_id, "PAYMENT_SUCCESS", f"plan={plan}", "stripe")
    return "<html><body style='background:#000;color:#fff;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;flex-direction:column;'><h2>✓ Paiement validé !</h2><p>Retournez dans le launcher et reconnectez-vous.</p></body></html>"

@app.get("/api/payment/cancel")
def payment_cancel():
    return "<html><body style='background:#000;color:#fff;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;flex-direction:column;'><h2>Paiement annulé</h2><p>Retournez dans le launcher.</p></body></html>"

@app.post("/api/payment/webhook")
def stripe_webhook():
    if not STRIPE_WEBHOOK:
        return jsonify({"ok": True})
    payload = request.get_data()
    sig     = request.headers.get("Stripe-Signature","")
    try:
        event = stripe.Webhook.construct_event(payload, sig, STRIPE_WEBHOOK)
    except:
        return jsonify({"error":"Webhook invalide"}), 400
    if event["type"] == "checkout.session.completed":
        s    = event["data"]["object"]
        uid  = s["metadata"].get("user_id","")
        plan = s["metadata"].get("plan","monthly")
        days = PLANS.get(plan,{}).get("days",30)
        exp  = (datetime.datetime.utcnow() + datetime.timedelta(days=days)).isoformat()
        sid  = s["id"]
        with get_db() as con:
            if not con.execute("SELECT id FROM subscriptions WHERE payment_id=?", (sid,)).fetchone():
                con.execute("INSERT INTO subscriptions (id,user_id,plan,expires_at,payment_id) VALUES (?,?,?,?,?)",
                            (str(uuid.uuid4()), uid, plan, exp, sid))
                con.commit()
                log_it(uid, "WEBHOOK_SUB", f"plan={plan}")
    return jsonify({"ok": True})

# ── FRIENDS ──────────────────────────────────────────────────────────────────────
@app.post("/api/friends/add")
@auth_required
def friend_add(u):
    name = (request.json or {}).get("username","").strip()
    with get_db() as con:
        target = con.execute("SELECT * FROM users WHERE username=?", (name,)).fetchone()
        if not target: return jsonify({"error":"Utilisateur introuvable"}), 404
        target = dict(target)
        if target["id"] == u["id"]: return jsonify({"error":"Vous ne pouvez pas vous ajouter"}), 400
        existing = con.execute(
            "SELECT * FROM friends WHERE (from_user=? AND to_user=?) OR (from_user=? AND to_user=?)",
            (u["id"], target["id"], target["id"], u["id"])
        ).fetchone()
        if existing: return jsonify({"error":"Demande déjà envoyée ou déjà amis"}), 409
        con.execute("INSERT INTO friends (id,from_user,to_user) VALUES (?,?,?)",
                    (str(uuid.uuid4()), u["id"], target["id"]))
        con.commit()
    return jsonify({"message": f"Demande envoyée à {name}"})

@app.post("/api/friends/respond")
@auth_required
def friend_respond(u):
    d      = request.json or {}
    fid    = d.get("friend_id","")
    action = d.get("action","")
    with get_db() as con:
        row = con.execute("SELECT * FROM friends WHERE id=? AND to_user=?", (fid, u["id"])).fetchone()
        if not row: return jsonify({"error":"Demande introuvable"}), 404
        if action == "accept":
            con.execute("UPDATE friends SET status='accepted' WHERE id=?", (fid,))
            add_xp(u["id"], 5, "Nouvel ami")
        else:
            con.execute("DELETE FROM friends WHERE id=?", (fid,))
        con.commit()
    return jsonify({"message":"Mis à jour"})

@app.get("/api/friends")
@auth_required
def get_friends(u):
    with get_db() as con:
        rows = con.execute("""
            SELECT f.id, f.status, f.from_user, f.to_user,
                   u1.username as from_name, u2.username as to_name,
                   u1.xp as from_xp, u2.xp as to_xp
            FROM friends f
            JOIN users u1 ON f.from_user=u1.id
            JOIN users u2 ON f.to_user=u2.id
            WHERE f.from_user=? OR f.to_user=?
        """, (u["id"], u["id"])).fetchall()
    result = {"friends":[], "pending_sent":[], "pending_received":[]}
    for r in rows:
        r = dict(r)
        me_sender  = r["from_user"] == u["id"]
        other_name = r["to_name"] if me_sender else r["from_name"]
        other_xp   = r["to_xp"]   if me_sender else r["from_xp"]
        lvl = get_level_info(other_xp)
        entry = {"id": r["id"], "username": other_name, "level": lvl["level"], "title": lvl["title"]}
        if r["status"] == "accepted":      result["friends"].append(entry)
        elif me_sender:                    result["pending_sent"].append(entry)
        else:                              result["pending_received"].append(entry)
    return jsonify(result)

# ── ADMIN ─────────────────────────────────────────────────────────────────────────
@app.get("/api/admin/stats")
@admin_required
def admin_stats(u):
    with get_db() as con:
        total_users = con.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        active_subs = con.execute("SELECT COUNT(*) FROM subscriptions WHERE active=1 AND expires_at > datetime('now')").fetchone()[0]
        total_sessions = con.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
        paid = con.execute("SELECT COUNT(*) FROM subscriptions WHERE payment_id NOT LIKE 'code:%' AND payment_id != 'admin_grant'").fetchone()[0]
    return jsonify({"total_users":total_users, "active_subs":active_subs, "total_sessions":total_sessions, "paid_subs":paid})

@app.get("/api/admin/users")
@admin_required
def admin_users(u):
    with get_db() as con:
        rows = con.execute("SELECT * FROM users ORDER BY created_at DESC").fetchall()
    result = []
    for r in rows:
        ud = dict(r)
        result.append({
            "id":             ud["id"],
            "username":       ud["username"],
            "email":          ud.get("email") or "",
            "role":           ud["role"],
            "banned":         ud["banned"],
            "xp":             ud.get("xp",0),
            "level":          get_level_info(ud.get("xp",0)),
            "total_sessions": ud.get("total_sessions",0),
            "subscription":   sub_info(active_sub(ud["id"])),
            "created_at":     ud["created_at"],
        })
    return jsonify(result)

@app.post("/api/admin/ban")
@admin_required
def admin_ban(u):
    d = request.json or {}
    with get_db() as con:
        con.execute("UPDATE users SET banned=? WHERE id=?", (int(d.get("banned",1)), d.get("user_id")))
        con.commit()
    log_it(u["id"], "BAN" if d.get("banned") else "UNBAN", d.get("user_id",""))
    return jsonify({"message":"Mis à jour"})

@app.post("/api/admin/set-role")
@admin_required
def admin_set_role(u):
    d    = request.json or {}
    uid  = d.get("user_id")
    role = d.get("role","user")
    if role not in ("user","admin"): return jsonify({"error":"Rôle invalide"}), 400
    with get_db() as con:
        con.execute("UPDATE users SET role=? WHERE id=?", (role, uid))
        con.commit()
    log_it(u["id"], "SET_ROLE", f"{uid}->{role}")
    return jsonify({"message":"Rôle mis à jour"})

@app.post("/api/admin/delete-user")
@admin_required
def admin_delete_user(u):
    d   = request.json or {}
    uid = d.get("user_id")
    if uid == u["id"]: return jsonify({"error":"Impossible de supprimer son propre compte"}), 400
    with get_db() as con:
        con.execute("DELETE FROM subscriptions WHERE user_id=?", (uid,))
        con.execute("DELETE FROM friends WHERE from_user=? OR to_user=?", (uid, uid))
        con.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
        con.execute("DELETE FROM logs WHERE user_id=?", (uid,))
        con.execute("DELETE FROM users WHERE id=?", (uid,))
        con.commit()
    log_it(u["id"], "DELETE_USER", uid)
    return jsonify({"message":"Compte supprimé"})

@app.post("/api/admin/reset-password")
@admin_required
def admin_reset_password(u):
    d   = request.json or {}
    uid = d.get("user_id")
    pw  = d.get("password","")
    if len(pw) < 6: return jsonify({"error":"Mot de passe trop court (6 min)"}), 400
    h = bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode()
    with get_db() as con:
        con.execute("UPDATE users SET password=? WHERE id=?", (h, uid))
        con.commit()
    log_it(u["id"], "RESET_PASSWORD", uid)
    return jsonify({"message":"Mot de passe réinitialisé"})

@app.post("/api/admin/grant-sub")
@admin_required
def admin_grant(u):
    d    = request.json or {}
    uid  = d.get("user_id")
    plan = d.get("plan","monthly")
    days = PLANS.get(plan,{}).get("days", 30)
    exp  = (datetime.datetime.utcnow() + datetime.timedelta(days=days)).isoformat()
    with get_db() as con:
        con.execute("INSERT INTO subscriptions (id,user_id,plan,expires_at,payment_id) VALUES (?,?,?,?,?)",
                    (str(uuid.uuid4()), uid, plan, exp, "admin_grant"))
        con.commit()
    log_it(u["id"], "ADMIN_GRANT", f"{uid} plan={plan}")
    return jsonify({"message":"Abonnement accordé", "expires_at":exp})

@app.post("/api/admin/revoke-sub")
@admin_required
def admin_revoke(u):
    d   = request.json or {}
    uid = d.get("user_id")
    with get_db() as con:
        con.execute("UPDATE subscriptions SET active=0 WHERE user_id=? AND active=1", (uid,))
        con.commit()
    log_it(u["id"], "REVOKE_SUB", uid)
    return jsonify({"message":"Abonnement révoqué"})

@app.post("/api/admin/set-xp")
@admin_required
def admin_set_xp(u):
    d   = request.json or {}
    uid = d.get("user_id")
    xp  = int(d.get("xp",0))
    with get_db() as con:
        con.execute("UPDATE users SET xp=? WHERE id=?", (xp, uid))
        con.commit()
    log_it(u["id"], "SET_XP", f"{uid} xp={xp}")
    return jsonify({"message":"XP mis à jour"})

@app.post("/api/admin/activation/create")
@admin_required
def admin_create_code(u):
    d    = request.json or {}
    code = d.get("code","").strip().upper()
    plan = d.get("plan","monthly")
    mu   = int(d.get("max_uses",1))
    if not code: return jsonify({"error":"Code requis"}), 400
    try:
        with get_db() as con:
            con.execute("INSERT INTO activation_codes (id,code,plan,max_uses,created_by) VALUES (?,?,?,?,?)",
                        (str(uuid.uuid4()), code, plan, mu, u["id"]))
            con.commit()
        log_it(u["id"], "CODE_CREATED", f"{code} plan={plan}")
        return jsonify({"message":"Code créé"})
    except sqlite3.IntegrityError:
        return jsonify({"error":"Code déjà existant"}), 409

@app.post("/api/admin/activation/delete")
@admin_required
def admin_delete_code(u):
    code_id = (request.json or {}).get("code_id","")
    with get_db() as con:
        con.execute("DELETE FROM activation_codes WHERE id=?", (code_id,))
        con.commit()
    log_it(u["id"], "CODE_DELETED", code_id)
    return jsonify({"message":"Code supprimé"})

@app.get("/api/admin/activations")
@admin_required
def admin_activations(u):
    with get_db() as con:
        rows = con.execute("SELECT * FROM activation_codes ORDER BY created_at DESC").fetchall()
    return jsonify([dict(r) for r in rows])

@app.get("/api/admin/subscriptions")
@admin_required
def admin_subs(u):
    with get_db() as con:
        rows = con.execute("""
            SELECT s.*, u.username FROM subscriptions s
            JOIN users u ON s.user_id=u.id
            ORDER BY s.expires_at DESC
        """).fetchall()
    return jsonify([dict(r) for r in rows])

@app.get("/api/admin/logs")
@admin_required
def admin_logs(u):
    with get_db() as con:
        rows = con.execute("""
            SELECT l.*, u.username FROM logs l
            LEFT JOIN users u ON l.user_id=u.id
            ORDER BY l.ts DESC LIMIT 500
        """).fetchall()
    return jsonify([dict(r) for r in rows])

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    print(f"Araxis API v4 → http://localhost:{port}")
    app.run(host="0.0.0.0", port=port, debug=False)
