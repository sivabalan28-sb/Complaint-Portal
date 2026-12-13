"""College complaint portal.  Run:  pip install flask   then   python app.py"""
import random, secrets, sqlite3
from flask import Flask, g, request, session, redirect, url_for, render_template, abort, flash
from jinja2 import DictLoader
from markupsafe import Markup
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)
CATEGORIES = ["Classroom", "Hostel", "Transport", "Canteen", "Other"]
STATUSES = ["Pending", "In Progress", "Resolved"]
ICONS = {"Classroom": "📚", "Hostel": "🏠", "Transport": "🚌", "Canteen": "🍛", "Other": "📌"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS students(id INTEGER PRIMARY KEY, student_id TEXT UNIQUE,
  password TEXT, is_admin INTEGER DEFAULT 0, must_change INTEGER DEFAULT 1);
CREATE TABLE IF NOT EXISTS complaints(id INTEGER PRIMARY KEY, owner INTEGER, title TEXT,
  body TEXT, category TEXT, visibility TEXT, status TEXT DEFAULT 'Pending',
  reply TEXT DEFAULT '', reported INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS votes(complaint INTEGER, student INTEGER, vote INTEGER,
  PRIMARY KEY(complaint, student));
CREATE TABLE IF NOT EXISTS comments(id INTEGER PRIMARY KEY, complaint INTEGER,
  student INTEGER, message TEXT, reported INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS aliases(complaint INTEGER, student INTEGER, number INTEGER,
  PRIMARY KEY(complaint, student), UNIQUE(complaint, number));
"""

# Posts with their random number and vote counts (never the student ID)
LIST = """SELECT c.*, a.number,
 (SELECT COUNT(*) FROM votes WHERE complaint=c.id AND vote=1) AS agree,
 (SELECT COUNT(*) FROM votes WHERE complaint=c.id AND vote=-1) AS disagree,
 (SELECT COUNT(*) FROM comments WHERE complaint=c.id AND reported=1) AS flagged,
 (SELECT COUNT(*) FROM comments WHERE complaint=c.id) AS chats
 FROM complaints c JOIN aliases a ON a.complaint=c.id AND a.student=c.owner """

def db():
    if "db" not in g:
        g.db = sqlite3.connect("portal.db")
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close(_):
    if "db" in g:
        g.db.close()

def run(sql, *args):
    cur = db().execute(sql, args)
    if db().in_transaction:
        db().commit()
    return cur

def alias(cid, uid):
    """A different random number for each student on each complaint."""
    while True:
        row = run("SELECT number FROM aliases WHERE complaint=? AND student=?", cid, uid).fetchone()
        if row:
            return row["number"]
        run("INSERT OR IGNORE INTO aliases VALUES(?,?,?)", cid, uid, random.randint(1000, 9999))

@app.before_request
def guard():
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST" and request.form.get("csrf") != session["csrf"]:
        abort(400)
    g.user = run("SELECT * FROM students WHERE id=?", session.get("uid")).fetchone()
    if request.endpoint != "login":
        if not g.user:
            return redirect(url_for("login"))
        if g.user["must_change"] and request.endpoint not in ("password", "logout"):
            return redirect(url_for("password"))

@app.context_processor
def inject():
    counts = {}
    if g.get("user"):
        where = "" if g.user["is_admin"] else "WHERE visibility='public'"
        counts = {r[0]: r[1] for r in run(f"SELECT category, COUNT(*) FROM complaints {where} GROUP BY category")}
    return {"icons": ICONS, "counts": counts, "token": Markup(f'<input type="hidden" name="csrf" value="{session.get("csrf", "")}">'),
            "statuses": STATUSES, "categories": CATEGORIES}

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        sid = request.form["student_id"].strip()
        if sid.lower() != "admin" and not sid.upper().startswith("SEC"):
            flash("Invalid ID.")
            return render_template("login.html")
        u = run("SELECT * FROM students WHERE student_id=? COLLATE NOCASE", sid).fetchone()
        if u and check_password_hash(u["password"], request.form["password"]):
            session.clear()
            session["uid"] = u["id"]
            return redirect(url_for("feed"))
        flash("Wrong student ID or password.")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))

@app.route("/password", methods=["GET", "POST"])
def password():
    if request.method == "POST":
        new_pw = request.form["password"]
        if len(new_pw) >= 8:
            run("UPDATE students SET password=?, must_change=0 WHERE id=?",
                generate_password_hash(new_pw), g.user["id"])
            return redirect(url_for("feed"))
        flash("Use at least 8 characters.")
    return render_template("password.html")

@app.route("/")
def feed():
    mine, cat = request.args.get("mine"), request.args.get("cat")
    q = request.args.get("q", "").strip()
    where, args = ["c.visibility='public'"], []
    if mine:
        where, args = ["c.owner=?"], [g.user["id"]]
    elif g.user["is_admin"]:
        where = []
    if cat in CATEGORIES:
        where.append("c.category=?")
        args.append(cat)
    if q:
        where.append("(c.title LIKE ? OR c.body LIKE ?)")
        args += [f"%{q}%"] * 2
    sql = LIST + ("WHERE " + " AND ".join(where) if where else "") + " ORDER BY c.id DESC"
    heading = cat if cat in CATEGORIES else "My complaints" if mine else "All complaints"
    return render_template("feed.html", posts=run(sql, *args).fetchall(), heading=heading, q=q)

@app.route("/new", methods=["GET", "POST"])
def new():
    if g.user["is_admin"]:
        abort(403)
    if request.method == "POST":
        f = request.form
        title, body = f["title"].strip(), f["body"].strip()
        visibility = "public" if f.get("visibility") == "public" else "private"
        if title and body and f["category"] in CATEGORIES:
            cid = run("INSERT INTO complaints(owner,title,body,category,visibility) VALUES(?,?,?,?,?)",
                      g.user["id"], title, body, f["category"], visibility).lastrowid
            alias(cid, g.user["id"])
            return redirect(url_for("view", cid=cid))
        flash("Fill in the title and details.")
    return render_template("new.html")

def get_post(cid):
    p = run(LIST + "WHERE c.id=?", cid).fetchone()
    if not p or not (p["visibility"] == "public" or p["owner"] == g.user["id"] or g.user["is_admin"]):
        abort(404)
    return p

@app.route("/c/<int:cid>")
def view(cid):
    p = get_post(cid)
    comments = run("""SELECT m.id, m.message, m.reported, a.number FROM comments m
        JOIN aliases a ON a.complaint=m.complaint AND a.student=m.student
        WHERE m.complaint=? ORDER BY m.id""", cid).fetchall()
    return render_template("view.html", p=p, comments=comments)

@app.route("/c/<int:cid>/<action>", methods=["POST"])
def act(cid, action):
    get_post(cid)  # blocks access to other people's private posts
    uid, admin, f = g.user["id"], g.user["is_admin"], request.form
    if action == "vote" and not admin and f.get("vote") in ("1", "-1"):
        run("INSERT OR REPLACE INTO votes VALUES(?,?,?)", cid, uid, int(f["vote"]))
    elif action == "comment" and not admin and f["message"].strip():
        alias(cid, uid)
        run("INSERT INTO comments(complaint,student,message) VALUES(?,?,?)",
            cid, uid, f["message"].strip()[:500])
    elif action == "report" and not admin:
        if f.get("comment"):
            run("UPDATE comments SET reported=1 WHERE id=? AND complaint=?", f["comment"], cid)
        else:
            run("UPDATE complaints SET reported=1 WHERE id=?", cid)
        flash("Reported to the admin.")
    elif action == "update" and admin and f.get("status") in STATUSES:
        run("UPDATE complaints SET status=?, reply=?, reported=0 WHERE id=?",
            f["status"], f["reply"].strip(), cid)
    elif action == "remove" and admin:
        run("DELETE FROM comments WHERE id=? AND complaint=?", f["comment"], cid)
    elif action == "delete" and admin:
        for table in ("votes", "comments", "aliases"):
            run(f"DELETE FROM {table} WHERE complaint=?", cid)
        run("DELETE FROM complaints WHERE id=?", cid)
        return redirect(url_for("feed"))
    else:
        abort(403)
    return redirect(url_for("view", cid=cid))

@app.route("/students", methods=["GET", "POST"])
def students():
    if not g.user["is_admin"]:
        abort(403)
    if request.method == "POST":
        sid, pw = request.form["student_id"].strip().upper(), request.form["password"]
        if not sid.startswith("SEC"):
            flash("Invalid ID. It must start with SEC.")
        elif len(pw) < 8:
            flash("Password needs 8 or more characters.")
        else:
            try:
                run("INSERT INTO students(student_id,password) VALUES(?,?)", sid, generate_password_hash(pw))
                flash("Student added.")
            except sqlite3.IntegrityError:
                flash("That student ID already exists.")
    return render_template("students.html")

PAGES = {
"base.html": """<!doctype html><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Campus Voice</title>
<style>
*{box-sizing:border-box} body{margin:0;font:15px/1.45 system-ui,'Segoe UI',sans-serif;color:#1f2933;background:#fff}
a{color:inherit;text-decoration:none}
.app{display:flex;min-height:100vh}
aside{width:240px;flex:none;border-right:1px solid #e5e7eb;padding:14px 10px}
aside a{display:flex;gap:10px;padding:10px 12px;border-radius:8px;font-weight:600}
aside a:hover,aside a.on{background:#e0f4f7;color:#087e8b}
aside h4{margin:18px 12px 4px;color:#6b7280}
.badge{margin-left:auto;align-self:center;background:#f5821f;color:#fff;border-radius:20px;padding:0 8px;font-size:12px;font-weight:700}
main{flex:1;min-width:0;max-width:760px;padding:8px 18px}
main:only-child{max-width:440px;margin:auto}
.row{display:flex;gap:12px;padding:12px;border-radius:8px;align-items:center}
.row:hover{background:#d9f0f4}
.avatar{width:50px;height:50px;border-radius:50%;background:#ffe9a8;display:grid;place-items:center;font-size:24px;flex:none}
.info{flex:1;min-width:0} .info div{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.preview{color:#087e8b}
input,textarea,select,button{font:inherit;padding:10px;margin:4px 0;border:1px solid #d1d5db;border-radius:8px}
input:not([type=hidden]),textarea,select{display:block;width:100%}
button{background:#087e8b;color:#fff;border:0;cursor:pointer}
.link{background:none;color:#a33;padding:0;font-size:13px}
.msg{background:#fff6c7;padding:10px;border-radius:8px} .text{white-space:pre-wrap}
.chat{background:#eef6f7;padding:8px 12px;margin:8px 0;border-radius:12px}
@media(max-width:640px){.app{display:block}aside{width:auto;display:flex;overflow-x:auto;border-right:0;border-bottom:1px solid #e5e7eb}
aside a{flex:none}aside h4{display:none}}
</style><div class="app">
{% if g.user and not g.user.must_change %}<aside>
<a href="/" class="{{ 'on' if request.path == '/' and not request.args.get('mine') and not request.args.get('cat') }}">💬 All complaints</a>
{% if g.user.is_admin %}<a href="/students">👥 Students</a>{% else %}<a href="/new">✏️ New complaint</a>
<a href="/?mine=1" class="{{ 'on' if request.args.get('mine') }}">🗂️ My complaints</a>{% endif %}
<h4>Folders</h4>
{% for c in categories %}<a href="/?cat={{ c }}" class="{{ 'on' if request.args.get('cat') == c }}">{{ icons[c] }} {{ c }}
{% if counts.get(c) %}<span class="badge">{{ counts[c] }}</span>{% endif %}</a>{% endfor %}
<a href="/password">🔑 Password</a><a href="/logout">🚪 Log out</a></aside>{% endif %}
<main>{% for m in get_flashed_messages() %}<p class="msg">{{ m }}</p>{% endfor %}{% block body %}{% endblock %}</main></div>""",

"login.html": """{% extends "base.html" %}{% block body %}<h1>Log in</h1>
<form method="post">{{ token }}<input name="student_id" placeholder="Student ID" required>
<input name="password" type="password" placeholder="Password" required><button>Log in</button></form>
<p>Other students never see your student ID.</p>{% endblock %}""",

"password.html": """{% extends "base.html" %}{% block body %}<h1>Set your own password</h1>
<form method="post">{{ token }}<input name="password" type="password" minlength="8" required
placeholder="New password"><button>Save password</button></form>{% endblock %}""",

"feed.html": """{% extends "base.html" %}{% block body %}<h2>{{ heading }}</h2>
<form>{% for k in ("mine", "cat") %}{% if request.args.get(k) %}<input type="hidden" name="{{ k }}" value="{{ request.args.get(k) }}">{% endif %}{% endfor %}
<input name="q" value="{{ q }}" placeholder="🔍 Search"></form>
{% for p in posts %}<a class="row" href="/c/{{ p.id }}"><span class="avatar">{{ icons[p.category] }}</span>
<div class="info"><div><b>{{ p.title }}</b>{% if p.visibility == 'private' %} 🔒{% endif %}{% if g.user.is_admin and (p.reported or p.flagged) %} ⚠️{% endif %}</div>
<div class="preview">User {{ p.number }}: {{ p.body }}</div>
<div><small>{{ p.status }} &nbsp; 👍 {{ p.agree }} &nbsp; 👎 {{ p.disagree }}</small></div></div>
{% if p.chats %}<span class="badge">{{ p.chats }}</span>{% endif %}</a>
{% else %}<p>No complaints found.</p>{% endfor %}{% endblock %}""",

"new.html": """{% extends "base.html" %}{% block body %}<h1>New complaint</h1>
<p class="msg">Your student ID is never shown to other students. Only authorised staff can access it,
in cases of abuse or safety concerns.</p>
<form method="post">{{ token }}<input name="title" maxlength="100" placeholder="Title" required>
<textarea name="body" rows="5" placeholder="What happened?" required></textarea>
<select name="category">{% for c in categories %}<option>{{ c }}</option>{% endfor %}</select>
<select name="visibility"><option value="private">Private (only you and admin)</option>
<option value="public">Public (all students)</option></select><button>Post complaint</button></form>{% endblock %}""",

"view.html": """{% extends "base.html" %}{% block body %}<article><h2>{{ p.title }}</h2>
<small>User {{ p.number }} in {{ p.category }} ({{ p.visibility }}): <b>{{ p.status }}</b></small>
<p class="text">{{ p.body }}</p>{% if p.reply %}<p class="msg">Admin: {{ p.reply }}</p>{% endif %}
{% if g.user.is_admin %}
<form method="post" action="/c/{{ p.id }}/update">{{ token }}
<select name="status">{% for s in statuses %}<option {% if s == p.status %}selected{% endif %}>{{ s }}</option>{% endfor %}</select>
<textarea name="reply" placeholder="Reply">{{ p.reply }}</textarea><button>Save reply</button></form>
<form method="post" action="/c/{{ p.id }}/delete" onsubmit="return confirm('Delete this post?')">{{ token }}<button class="link">Delete post</button></form>
{% else %}
<form method="post" action="/c/{{ p.id }}/vote">{{ token }}<button name="vote" value="1">👍 Agree {{ p.agree }}</button>
<button name="vote" value="-1">👎 Disagree {{ p.disagree }}</button></form>
<form method="post" action="/c/{{ p.id }}/report">{{ token }}<button class="link">Report post</button></form>
{% endif %}</article><h3>Chat</h3>
{% for m in comments %}<div class="chat"><b>User {{ m.number }}</b>: {{ m.message }}
<form method="post" action="/c/{{ p.id }}/{{ 'remove' if g.user.is_admin else 'report' }}">{{ token }}
<input type="hidden" name="comment" value="{{ m.id }}"><button class="link">
{% if g.user.is_admin %}Remove{% if m.reported %} (reported){% endif %}{% else %}Report{% endif %}</button></form></div>{% endfor %}
{% if not g.user.is_admin %}<form method="post" action="/c/{{ p.id }}/comment">{{ token }}
<input name="message" maxlength="500" placeholder="Write a message" required><button>Send</button></form>{% endif %}{% endblock %}""",

"students.html": """{% extends "base.html" %}{% block body %}<h1>Add a student</h1>
<form method="post">{{ token }}<input name="student_id" placeholder="Student ID" required>
<input name="password" type="password" placeholder="Temporary password" minlength="8" required><button>Add student</button></form>{% endblock %}""",
}
app.jinja_loader = DictLoader(PAGES)

def setup():
    with app.app_context():
        db().executescript(SCHEMA)
        if not run("SELECT 1 FROM students WHERE is_admin=1").fetchone():
            pw = ""
            while len(pw) < 8:
                pw = input("Create an admin password (8+ characters): ")
            run("INSERT INTO students(student_id,password,is_admin,must_change) VALUES('admin',?,1,0)",
                generate_password_hash(pw))

if __name__ == "__main__":
    setup()
    app.run(host="0.0.0.0")
