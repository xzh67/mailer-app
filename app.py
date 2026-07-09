"""Mailer App — Flask email-sending webapp with user registration."""
import os
import re
import secrets
import sqlite3
import smtplib
import logging
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime, timedelta
from functools import wraps
from contextlib import contextmanager

import bcrypt
from flask import (
    Flask, render_template, request, redirect, url_for,
    session, flash, jsonify, g
)
from markupsafe import escape

# ── App setup ──────────────────────────────────────────────────────────────
app = Flask(__name__)
app.secret_key = secrets.token_hex(32)

DB_PATH = os.environ.get("DB_PATH", os.path.join(os.path.dirname(__file__), "data.db"))

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("mailer")

# ── Database ────────────────────────────────────────────────────────────────
@contextmanager
def get_db():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA foreign_keys=ON")
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def init_db():
    with get_db() as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                username    TEXT    NOT NULL UNIQUE,
                password    TEXT    NOT NULL,
                role        TEXT    NOT NULL DEFAULT 'user',
                created_at  TEXT    NOT NULL DEFAULT (datetime('now')),
                is_active   INTEGER NOT NULL DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS settings (
                key   TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS email_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id     INTEGER NOT NULL,
                sender      TEXT    NOT NULL,
                recipients  TEXT    NOT NULL,
                subject     TEXT    NOT NULL,
                sent_at     TEXT    NOT NULL DEFAULT (datetime('now')),
                status      TEXT    NOT NULL DEFAULT 'sent',
                FOREIGN KEY (user_id) REFERENCES users(id)
            );
        """)
        # defaults
        db.execute(
            "INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)",
            ("registration_enabled", "true")
        )
        db.execute(
            "INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)",
            ("smtp_host", "")
        )
        db.execute(
            "INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)",
            ("smtp_port", "587")
        )
        db.execute(
            "INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)",
            ("smtp_username", "")
        )
        db.execute(
            "INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)",
            ("smtp_password", "")
        )
        db.execute(
            "INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)",
            ("smtp_use_tls", "true")
        )
        db.execute(
            "INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)",
            ("default_sender", "")
        )
        # create default admin if none exists
        admin = db.execute("SELECT id FROM users WHERE role='admin'").fetchone()
        if not admin:
            pw = bcrypt.hashpw("admin123".encode(), bcrypt.gensalt()).decode()
            db.execute(
                "INSERT INTO users(username,password,role) VALUES(?,?,?)",
                ("admin", pw, "admin")
            )
            log.info("Default admin user created: admin / admin123")


def get_setting(key, default=""):
    with get_db() as db:
        row = db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(key, value):
    with get_db() as db:
        db.execute(
            "INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)",
            (key, str(value))
        )


# ── Auth helpers ────────────────────────────────────────────────────────────
def login_required(f):
    @wraps(f)
    def decorated(*a, **kw):
        if "user_id" not in session:
            flash("请先登录", "warning")
            return redirect(url_for("login"))
        return f(*a, **kw)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*a, **kw):
        if "user_id" not in session:
            flash("请先登录", "warning")
            return redirect(url_for("login"))
        if session.get("role") != "admin":
            flash("需要管理员权限", "danger")
            return redirect(url_for("index"))
        return f(*a, **kw)
    return decorated


def get_csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(16)
    return session["_csrf_token"]


def check_csrf():
    token = request.form.get("_csrf_token", "")
    if not token or token != session.get("_csrf_token", ""):
        flash("请求无效，请刷新重试", "danger")
        return False
    return True


@app.context_processor
def inject_csrf():
    return {"csrf_token": get_csrf_token()}


# ── Validation ──────────────────────────────────────────────────────────────
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_\u4e00-\u9fff]{2,20}$")
PASSWORD_MIN = 6


def validate_username(u):
    if not USERNAME_RE.match(u):
        return "用户名 2-20 个字符，只能包含字母、数字、下划线、中文"
    return None


def validate_password(p):
    if len(p) < PASSWORD_MIN:
        return f"密码至少 {PASSWORD_MIN} 位"
    return None


# ── Routes — Auth ───────────────────────────────────────────────────────────
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        if not check_csrf():
            return redirect(url_for("login"))
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        if not username or not password:
            flash("请填写用户名和密码", "warning")
            return redirect(url_for("login"))
        with get_db() as db:
            user = db.execute(
                "SELECT id,username,password,role,is_active FROM users WHERE username=?",
                (username,)
            ).fetchone()
        if not user:
            flash("用户名或密码错误", "danger")
            return redirect(url_for("login"))
        if not user["is_active"]:
            flash("账户已被禁用，请联系管理员", "danger")
            return redirect(url_for("login"))
        if not bcrypt.checkpw(password.encode(), user["password"].encode()):
            flash("用户名或密码错误", "danger")
            return redirect(url_for("login"))
        session.permanent = True
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        session["role"] = user["role"]
        flash("登录成功", "success")
        return redirect(url_for("index"))
    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if get_setting("registration_enabled") != "true":
        flash("注册功能已关闭", "warning")
        return redirect(url_for("login"))
    if request.method == "POST":
        if not check_csrf():
            return redirect(url_for("register"))
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        err = validate_username(username) or validate_password(password)
        if err:
            flash(err, "warning")
            return redirect(url_for("register"))
        with get_db() as db:
            exists = db.execute(
                "SELECT id FROM users WHERE username=?", (username,)
            ).fetchone()
            if exists:
                flash("用户名已存在", "warning")
                return redirect(url_for("register"))
            hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
            db.execute(
                "INSERT INTO users(username,password,role) VALUES(?,?,?)",
                (username, hashed, "user")
            )
        flash("注册成功，请登录", "success")
        return redirect(url_for("login"))
    return render_template("register.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("已退出登录", "info")
    return redirect(url_for("login"))


# ── Routes — Main ───────────────────────────────────────────────────────────
@app.route("/")
@login_required
def index():
    return render_template("index.html")


@app.route("/send", methods=["POST"])
@login_required
def send():
    if not check_csrf():
        return redirect(url_for("index"))

    smtp_host = get_setting("smtp_host")
    if not smtp_host:
        flash("SMTP 未配置，请联系管理员", "danger")
        return redirect(url_for("index"))

    to = request.form.get("to", "").strip()
    subject = request.form.get("subject", "").strip()
    body = request.form.get("body", "").strip()
    sender = get_setting("default_sender") or get_setting("smtp_username")

    if not to:
        flash("请填写收件人", "warning")
        return redirect(url_for("index"))
    if not subject:
        flash("请填写主题", "warning")
        return redirect(url_for("index"))
    if not body:
        flash("请填写邮件内容", "warning")
        return redirect(url_for("index"))

    # Basic email validation
    recipients = [r.strip() for r in to.split(",") if r.strip()]
    email_re = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    for r in recipients:
        if not email_re.match(r):
            flash(f"收件人格式错误: {escape(r)}", "danger")
            return redirect(url_for("index"))

    smtp_port = int(get_setting("smtp_port", "587"))
    smtp_user = get_setting("smtp_username")
    smtp_pass = get_setting("smtp_password")
    use_tls = get_setting("smtp_use_tls", "true") == "true"

    msg = MIMEMultipart()
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    msg["Subject"] = subject
    msg.attach(MIMEText(body, "plain", "utf-8"))

    status = "sent"
    try:
        if use_tls:
            server = smtplib.SMTP(smtp_host, smtp_port, timeout=15)
            server.starttls()
        else:
            server = smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=15)
        if smtp_user:
            server.login(smtp_user, smtp_pass)
        server.sendmail(sender, recipients, msg.as_string())
        server.quit()
    except smtplib.SMTPAuthenticationError:
        status = "auth_failed"
        flash("SMTP 认证失败，请检查用户名和密码", "danger")
        log.error("SMTP auth failed for user=%s", smtp_user)
    except smtplib.SMTPConnectError:
        status = "connect_failed"
        flash("无法连接到 SMTP 服务器", "danger")
        log.error("SMTP connect failed host=%s port=%s", smtp_host, smtp_port)
    except Exception as e:
        status = "failed"
        flash(f"发送失败: {escape(str(e))}", "danger")
        log.exception("Send error")

    with get_db() as db:
        db.execute(
            "INSERT INTO email_log(user_id,sender,recipients,subject,status) VALUES(?,?,?,?,?)",
            (session["user_id"], sender, ", ".join(recipients), subject, status)
        )
    if status == "sent":
        flash("邮件发送成功", "success")
    return redirect(url_for("index"))


# ── Routes — Admin ──────────────────────────────────────────────────────────
@app.route("/admin")
@admin_required
def admin():
    with get_db() as db:
        users = db.execute(
            "SELECT id,username,role,is_active,created_at FROM users ORDER BY id"
        ).fetchall()
        logs = db.execute(
            """SELECT e.id,u.username,e.sender,e.recipients,e.subject,e.sent_at,e.status
               FROM email_log e JOIN users u ON e.user_id=u.id
               ORDER BY e.id DESC LIMIT 50"""
        ).fetchall()
        stats = {
            "total_users": db.execute("SELECT COUNT(*) as c FROM users").fetchone()["c"],
            "total_emails": db.execute("SELECT COUNT(*) as c FROM email_log").fetchone()["c"],
            "failed_emails": db.execute(
                "SELECT COUNT(*) as c FROM email_log WHERE status!='sent'"
            ).fetchone()["c"],
        }
    settings = {
        "registration_enabled": get_setting("registration_enabled"),
        "smtp_host": get_setting("smtp_host"),
        "smtp_port": get_setting("smtp_port"),
        "smtp_username": get_setting("smtp_username"),
        "smtp_password": "●●●●●●" if get_setting("smtp_password") else "",
        "smtp_use_tls": get_setting("smtp_use_tls"),
        "default_sender": get_setting("default_sender"),
    }
    return render_template(
        "admin.html", users=users, logs=logs, stats=stats, settings=settings
    )


@app.route("/admin/settings", methods=["POST"])
@admin_required
def admin_settings():
    if not check_csrf():
        return redirect(url_for("admin"))
    set_setting("registration_enabled", request.form.get("registration_enabled", "false"))
    set_setting("smtp_host", request.form.get("smtp_host", "").strip())
    set_setting("smtp_port", request.form.get("smtp_port", "587").strip())
    set_setting("smtp_username", request.form.get("smtp_username", "").strip())
    set_setting("smtp_use_tls", request.form.get("smtp_use_tls", "false"))
    set_setting("default_sender", request.form.get("default_sender", "").strip())
    smtp_pass = request.form.get("smtp_password", "").strip()
    if smtp_pass and smtp_pass != "●●●●●●":
        set_setting("smtp_password", smtp_pass)
    flash("设置已保存", "success")
    return redirect(url_for("admin"))


@app.route("/admin/user/<int:uid>/toggle", methods=["POST"])
@admin_required
def admin_toggle_user(uid):
    if not check_csrf():
        return redirect(url_for("admin"))
    if uid == session["user_id"]:
        flash("不能禁用自己的账户", "warning")
        return redirect(url_for("admin"))
    with get_db() as db:
        user = db.execute("SELECT is_active FROM users WHERE id=?", (uid,)).fetchone()
        if not user:
            flash("用户不存在", "danger")
            return redirect(url_for("admin"))
        db.execute(
            "UPDATE users SET is_active=? WHERE id=?",
            (0 if user["is_active"] else 1, uid)
        )
    flash("用户状态已更新", "success")
    return redirect(url_for("admin"))


@app.route("/admin/user/<int:uid>/delete", methods=["POST"])
@admin_required
def admin_delete_user(uid):
    if not check_csrf():
        return redirect(url_for("admin"))
    if uid == session["user_id"]:
        flash("不能删除自己的账户", "warning")
        return redirect(url_for("admin"))
    with get_db() as db:
        db.execute("DELETE FROM users WHERE id=? AND role!='admin'", (uid,))
    flash("用户已删除", "success")
    return redirect(url_for("admin"))


@app.route("/admin/change-password", methods=["POST"])
@admin_required
def admin_change_password():
    if not check_csrf():
        return redirect(url_for("admin"))
    old_pw = request.form.get("old_password", "")
    new_pw = request.form.get("new_password", "")
    err = validate_password(new_pw)
    if err:
        flash(err, "warning")
        return redirect(url_for("admin"))
    with get_db() as db:
        user = db.execute(
            "SELECT password FROM users WHERE id=?", (session["user_id"],)
        ).fetchone()
        if not bcrypt.checkpw(old_pw.encode(), user["password"].encode()):
            flash("原密码错误", "danger")
            return redirect(url_for("admin"))
        hashed = bcrypt.hashpw(new_pw.encode(), bcrypt.gensalt()).decode()
        db.execute("UPDATE users SET password=? WHERE id=?", (hashed, session["user_id"]))
    flash("密码已修改", "success")
    return redirect(url_for("admin"))


# ── Error handlers ──────────────────────────────────────────────────────────
@app.errorhandler(404)
def not_found(e):
    return render_template("404.html"), 404


@app.errorhandler(500)
def server_error(e):
    return render_template("500.html"), 500


# ── Run ─────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
