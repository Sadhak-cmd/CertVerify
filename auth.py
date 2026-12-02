"""
auth.py
Session-based authentication blueprint, decorators, and audit logging.
Python 3.8 compatible.
"""

from functools import wraps
from typing import Any, Dict, Optional

from flask import Blueprint, redirect, render_template_string, request, session, url_for
from werkzeug.security import check_password_hash

from db_connect import get_connection

auth_bp = Blueprint("auth", __name__)

LOGIN_TPL = """
<h1>Sign in</h1>
<p class="sub">Sign in with your registrar, student, or auditor account.</p>

{% if error %}<div class="banner bad"><b>Sign in failed</b>{{ error }}</div>{% endif %}

<div class="card">
<form method="post">
  <input type="hidden" name="next" value="{{ next_url }}">
  <label>Username</label>
  <input name="username" value="{{ username }}" autocomplete="username" required>
  <label>Password</label>
  <input name="password" type="password" autocomplete="current-password" required>
  <button type="submit">Sign in</button>
</form>
</div>
"""


def current_user() -> Optional[Dict[str, Any]]:
    """Return the logged-in user dict from session, or None."""
    if "user_id" not in session:
        return None
    return {
        "user_id": session.get("user_id"),
        "username": session.get("username"),
        "role": session.get("role"),
        "institution_id": session.get("institution_id"),
        "student_id": session.get("student_id"),
    }


def _log_auth_event(
    action: str,
    user_id: Optional[int] = None,
    entity_id: Optional[str] = None,
    details: Optional[str] = None,
) -> None:
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO audit_log (user_id, action, entity, entity_id, details)
            VALUES (%s, %s, %s, %s, %s);
            """,
            (user_id, action, "users", entity_id, details),
        )
        conn.commit()
    finally:
        conn.close()


def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if current_user() is None:
            next_url = request.full_path.rstrip("?") if request.query_string else request.path
            return redirect(url_for("auth.login", next=next_url))
        return f(*args, **kwargs)
    return wrapper


def role_required(*roles):
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            user = current_user()
            if user is None:
                next_url = request.full_path.rstrip("?") if request.query_string else request.path
                return redirect(url_for("auth.login", next=next_url))
            if user["role"] not in roles:
                from app import page
                return (
                    page(
                        "Forbidden",
                        "<div class='banner bad'><b>403 Forbidden</b>"
                        "You do not have permission to access this page.</div>",
                    ),
                    403,
                )
            return f(*args, **kwargs)
        return wrapper
    return decorator


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    from app import page

    next_url = request.values.get("next", "/")
    if not next_url.startswith("/"):
        next_url = "/"

    if request.method == "GET":
        return page("Sign in", LOGIN_TPL, error=None, username="", next_url=next_url)

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    conn = get_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute(
            """
            SELECT user_id, username, password_hash, role, institution_id, student_id
            FROM users
            WHERE username = %s;
            """,
            (username,),
        )
        user = cur.fetchone()
    finally:
        conn.close()

    if not user or not check_password_hash(user["password_hash"], password):
        _log_auth_event(
            action="LOGIN_FAILED",
            user_id=user["user_id"] if user else None,
            entity_id=str(user["user_id"]) if user else None,
            details=f"username={username}",
        )
        return page(
            "Sign in",
            LOGIN_TPL,
            error="Invalid username or password.",
            username=username,
            next_url=next_url,
        )

    session["user_id"] = user["user_id"]
    session["username"] = user["username"]
    session["role"] = user["role"]
    session["institution_id"] = user["institution_id"]
    session["student_id"] = user["student_id"]

    _log_auth_event(
        action="LOGIN_SUCCESS",
        user_id=user["user_id"],
        entity_id=str(user["user_id"]),
        details=f"username={user['username']}, role={user['role']}",
    )
    return redirect(next_url)


@auth_bp.route("/logout", methods=["GET"])
def logout():
    user = current_user()
    if user is not None:
        _log_auth_event(
            action="LOGOUT",
            user_id=user["user_id"],
            entity_id=str(user["user_id"]),
            details=f"username={user['username']}",
        )
    session.clear()
    return redirect("/")
