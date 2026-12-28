import os, secrets, sqlite3, uuid
from functools import wraps
from flask import Flask, g, render_template, request, redirect, url_for, session, flash, abort, send_from_directory
from werkzeug.security import generate_password_hash, check_password_hash

BASE = os.path.dirname(os.path.abspath(__file__))
UPLOADS = os.path.join(BASE, "uploads")
DB = os.path.join(BASE, "portal.db")
app = Flask(__name__)
app.config.update(SECRET_KEY=secrets.token_hex(16), MAX_CONTENT_LENGTH=2 * 1024 * 1024)

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT, email TEXT UNIQUE,
  password TEXT, role TEXT, resume TEXT);
CREATE TABLE IF NOT EXISTS jobs(id INTEGER PRIMARY KEY, employer_id INTEGER, title TEXT,
  company TEXT, location TEXT, type TEXT, pay TEXT, description TEXT);
CREATE TABLE IF NOT EXISTS applications(id INTEGER PRIMARY KEY, job_id INTEGER, student_id INTEGER,
  resume TEXT, status TEXT DEFAULT 'Applied', UNIQUE(job_id, student_id));
"""

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close(_):
    if "db" in g:
        g.db.close()

def query(sql, *args):
    return db().execute(sql, args).fetchall()

def run(sql, *args):
    cur = db().execute(sql, args)
    db().commit()
    return cur.lastrowid

def init_db():
    os.makedirs(UPLOADS, exist_ok=True)
    with app.app_context():
        db().executescript(SCHEMA)
        if not query("SELECT 1 FROM users"):
            pw = generate_password_hash("demo123")
            emp = run("INSERT INTO users(name,email,password,role) VALUES(?,?,?,?)", "Demo Employer", "hr@demo.com", pw, "employer")
            run("INSERT INTO users(name,email,password,role) VALUES(?,?,?,?)", "Demo Student", "student@demo.com", pw, "student")
            for job in [("Web Developer Intern", "TechNova", "Coimbatore", "Internship", "₹10,000/month", "Build pages with HTML, CSS and Flask."),
                        ("Data Analyst Intern", "InsightWorks", "Remote", "Internship", "₹12,000/month", "Clean data and prepare reports using SQL and Excel."),
                        ("Junior Python Developer", "CodeCraft", "Chennai", "Job", "₹4 LPA", "Write and test backend features.")]:
                run("INSERT INTO jobs(employer_id,title,company,location,type,pay,description) VALUES(?,?,?,?,?,?,?)", emp, *job)

@app.before_request
def load_user():
    rows = query("SELECT * FROM users WHERE id=?", session.get("uid"))
    g.user = rows[0] if rows else None
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST" and request.form.get("csrf") != session["csrf"]:
        abort(400)

def role(name):
    def deco(f):
        @wraps(f)
        def wrapper(*a, **kw):
            if not g.user or g.user["role"] != name:
                flash(f"Please log in as a {name}.")
                return redirect(url_for("login"))
            return f(*a, **kw)
        return wrapper
    return deco

@app.route("/")
def index():
    q, kind = request.args.get("q", "").strip(), request.args.get("type", "")
    jobs = query("""SELECT * FROM jobs WHERE (title||' '||company||' '||location) LIKE ?
                    AND (?='' OR type=?) ORDER BY id DESC""", f"%{q}%", kind, kind)
    return render_template("index.html", jobs=jobs, q=q, kind=kind)

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        f = request.form
        if f["role"] not in ("student", "employer") or len(f["password"]) < 6:
            flash("Choose a role and a password of at least 6 characters.")
        else:
            try:
                run("INSERT INTO users(name,email,password,role) VALUES(?,?,?,?)", f["name"].strip(),
                    f["email"].strip().lower(), generate_password_hash(f["password"]), f["role"])
                flash("Account created. Log in to continue.")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("That email is already registered.")
    return render_template("auth.html", register=True)

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        rows = query("SELECT * FROM users WHERE email=?", request.form["email"].strip().lower())
        if rows and check_password_hash(rows[0]["password"], request.form["password"]):
            session.clear()
            session["uid"] = rows[0]["id"]
            return redirect(url_for("dashboard"))
        flash("Wrong email or password.")
    return render_template("auth.html", register=False)

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("index"))

@app.route("/dashboard")
def dashboard():
    if not g.user:
        return redirect(url_for("login"))
    if g.user["role"] == "student":
        rows = query("""SELECT a.*, j.title, j.company FROM applications a JOIN jobs j ON j.id=a.job_id
                        WHERE student_id=?""", g.user["id"])
    else:
        rows = query("""SELECT a.*, j.title, u.name, u.email FROM applications a JOIN jobs j ON j.id=a.job_id
                        JOIN users u ON u.id=a.student_id WHERE j.employer_id=?""", g.user["id"])
    return render_template("dashboard.html", rows=rows)

@app.route("/resume", methods=["POST"])
@role("student")
def upload():
    file = request.files.get("resume")
    if not file or not file.filename.lower().endswith(".pdf") or file.read(5) != b"%PDF-":
        flash("Upload a PDF file (max 2 MB).")
    else:
        file.seek(0)
        name = uuid.uuid4().hex + ".pdf"
        file.save(os.path.join(UPLOADS, name))
        run("UPDATE users SET resume=? WHERE id=?", name, g.user["id"])
        flash("Resume uploaded.")
    return redirect(url_for("dashboard"))

@app.route("/resume/<name>")
def resume(name):
    if not g.user:
        abort(403)
    allowed = g.user["resume"] == name or query("""SELECT 1 FROM applications a JOIN jobs j ON j.id=a.job_id
        WHERE a.resume=? AND (j.employer_id=? OR a.student_id=?)""", name, g.user["id"], g.user["id"])
    if not allowed:
        abort(403)
    return send_from_directory(UPLOADS, name, as_attachment=True)

@app.route("/apply/<int:job_id>", methods=["POST"])
@role("student")
def apply(job_id):
    if not query("SELECT 1 FROM jobs WHERE id=?", job_id):
        abort(404)
    if not g.user["resume"]:
        flash("Upload your resume before applying.")
    else:
        try:
            run("INSERT INTO applications(job_id,student_id,resume) VALUES(?,?,?)", job_id, g.user["id"], g.user["resume"])
            flash("Application sent.")
        except sqlite3.IntegrityError:
            flash("You have already applied for this.")
    return redirect(url_for("dashboard"))

@app.route("/post", methods=["GET", "POST"])
@role("employer")
def post_job():
    if request.method == "POST":
        keys = ["title", "company", "location", "type", "pay", "description"]
        run(f"INSERT INTO jobs(employer_id,{','.join(keys)}) VALUES(?,?,?,?,?,?,?)",
            g.user["id"], *[request.form[k].strip() for k in keys])
        flash("Opening posted.")
        return redirect(url_for("index"))
    return render_template("post.html")

@app.route("/status/<int:app_id>", methods=["POST"])
@role("employer")
def status(app_id):
    value = request.form["status"]
    if value in ("Shortlisted", "Rejected", "Selected"):
        run("""UPDATE applications SET status=? WHERE id=? AND job_id IN
               (SELECT id FROM jobs WHERE employer_id=?)""", value, app_id, g.user["id"])
    return redirect(url_for("dashboard"))

init_db()
if __name__ == "__main__":
    app.run()
