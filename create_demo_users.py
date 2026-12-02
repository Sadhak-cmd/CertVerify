"""
create_demo_users.py
Idempotently creates demo user accounts for CertVerify:
  - One registrar per institution: reg_<institution_id>
  - First 10 students: stu_<roll_number>
  - One auditor: auditor

NOTE: These are demo credentials for local/coursework use only.
Python 3.8 compatible.
"""

from werkzeug.security import generate_password_hash
from db_connect import get_connection

# Demo credentials (not for production use)
DEMO_USER_PASSWORD = "demo1234"
DEMO_AUDITOR_PASSWORD = "audit1234"


def _ensure_user(cur, username, password, role, institution_id=None, student_id=None):
    cur.execute("SELECT user_id FROM users WHERE username = %s;", (username,))
    if cur.fetchone():
        return False
    cur.execute(
        """
        INSERT INTO users (username, password_hash, role, institution_id, student_id)
        VALUES (%s, %s, %s, %s, %s);
        """,
        (username, generate_password_hash(password), role, institution_id, student_id),
    )
    return True


def main():
    conn = get_connection()
    accounts = []
    try:
        cur = conn.cursor()

        # 1. Registrar accounts: one per institution
        cur.execute("SELECT institution_id FROM institutions ORDER BY institution_id ASC;")
        for (inst_id,) in cur.fetchall():
            username = f"reg_{inst_id}"
            created = _ensure_user(
                cur, username, DEMO_USER_PASSWORD, "registrar", institution_id=inst_id
            )
            accounts.append((username, "registrar", DEMO_USER_PASSWORD, f"institution_id={inst_id}", created))

        # 2. Student accounts: first 10 students
        cur.execute("SELECT student_id, roll_number FROM students ORDER BY student_id ASC LIMIT 10;")
        for student_id, roll_number in cur.fetchall():
            username = f"stu_{roll_number}"
            created = _ensure_user(
                cur, username, DEMO_USER_PASSWORD, "student", student_id=student_id
            )
            accounts.append((username, "student", DEMO_USER_PASSWORD, f"student_id={student_id}", created))

        # 3. Auditor account
        created = _ensure_user(cur, "auditor", DEMO_AUDITOR_PASSWORD, "auditor")
        accounts.append(("auditor", "auditor", DEMO_AUDITOR_PASSWORD, "-", created))

        conn.commit()
    finally:
        conn.close()

    print(f"{'Username':<20} {'Role':<12} {'Password':<12} {'Link':<18} {'Status'}")
    print("-" * 72)
    for username, role, pwd, link, created in accounts:
        status = "created" if created else "skipped (exists)"
        print(f"{username:<20} {role:<12} {pwd:<12} {link:<18} {status}")


if __name__ == "__main__":
    main()
