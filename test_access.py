"""
test_access.py
Tests role-based access control across all portals using Flask's test client.
"""

from app import app
from db_connect import get_connection


def _set_session(client, role, user_id=1, username="test_user", institution_id=None, student_id=None):
    with client.session_transaction() as sess:
        sess.clear()
        sess["user_id"] = user_id
        sess["username"] = username
        sess["role"] = role
        sess["institution_id"] = institution_id
        sess["student_id"] = student_id


def run_tests():
    client = app.test_client()

    # 1. Everyone can open / and /verifier
    assert client.get("/").status_code == 200
    assert client.get("/verifier").status_code == 200
    print("PASS  Anonymous can access / and /verifier (200)")

    # 2. Anonymous gets redirected (302) from /registrar, /student, /auditor
    for path in ("/registrar", "/student", "/auditor"):
        resp = client.get(path)
        assert resp.status_code == 302, f"Expected 302 for anonymous {path}, got {resp.status_code}"
        assert "/login" in resp.headers.get("Location", ""), f"Expected redirect to /login, got {resp.headers}"
    print("PASS  Anonymous redirected (302) from /registrar, /student, /auditor")

    # 3. Student gets 403 on /registrar and /auditor, 200 on /student
    _set_session(client, "student", user_id=10, username="stu_test", student_id=1)
    assert client.get("/student").status_code == 200
    assert client.get("/registrar").status_code == 403
    assert client.get("/auditor").status_code == 403
    assert client.get("/").status_code == 200
    assert client.get("/verifier").status_code == 200
    print("PASS  Student gets 200 on /student, 403 on /registrar and /auditor")

    # 4. Registrar gets 403 on /student and /auditor, 200 on /registrar
    _set_session(client, "registrar", user_id=20, username="reg_1", institution_id=1)
    assert client.get("/registrar").status_code == 200
    assert client.get("/student").status_code == 403
    assert client.get("/auditor").status_code == 403
    assert client.get("/").status_code == 200
    assert client.get("/verifier").status_code == 200
    print("PASS  Registrar gets 200 on /registrar, 403 on /student and /auditor")

    # 5. Auditor gets 200 on /auditor
    _set_session(client, "auditor", user_id=30, username="auditor")
    assert client.get("/auditor").status_code == 200
    print("PASS  Auditor gets 200 on /auditor")

    # 6. Registrar of institution A (1) gets 403 revoking institution B's certificate
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute("SELECT cert_id FROM certificates WHERE institution_id <> 1 LIMIT 1;")
        other_inst_cert = cur.fetchone()
        cur.execute("SELECT cert_id FROM certificates WHERE student_id <> 1 LIMIT 1;")
        other_stud_cert = cur.fetchone()
    finally:
        conn.close()

    if other_inst_cert:
        _set_session(client, "registrar", user_id=20, username="reg_1", institution_id=1)
        resp = client.post(
            "/registrar/revoke",
            data={"cert_id": str(other_inst_cert[0]), "reason": "unauthorized test"},
        )
        assert resp.status_code == 403, f"Expected 403 revoking other institution cert, got {resp.status_code}"
        print(f"PASS  Registrar of inst 1 got 403 revoking cert #{other_inst_cert[0]} from another institution")

    # 7. Student A (1) gets 404 on student B's certificate
    if other_stud_cert:
        _set_session(client, "student", user_id=10, username="stu_test", student_id=1)
        resp = client.get(f"/student/cert/{other_stud_cert[0]}")
        assert resp.status_code == 404, f"Expected 404 on other student's cert, got {resp.status_code}"
        print(f"PASS  Student 1 got 404 on student B's cert #{other_stud_cert[0]}")


    # 8. Auditor can open /auditor/chain, /auditor/anomalies, /auditor/log;
    #    registrar and student get 403 on all three
    for role, kwargs in (
        ("student", {"user_id": 10, "username": "stu_test", "student_id": 1}),
        ("registrar", {"user_id": 20, "username": "reg_1", "institution_id": 1}),
    ):
        _set_session(client, role, **kwargs)
        for path in ("/auditor/chain", "/auditor/anomalies", "/auditor/log"):
            assert client.get(path).status_code == 403, f"Expected 403 for {role} on {path}"

    _set_session(client, "auditor", user_id=None, username="auditor")
    for path in ("/auditor/chain", "/auditor/anomalies", "/auditor/log"):
        assert client.get(path).status_code == 200, f"Expected 200 for auditor on {path}"
    print("PASS  Auditor opens /auditor/chain, /auditor/anomalies, /auditor/log; student/registrar get 403")

    # 9. Chain audit page reports broken chain after certificate is altered and OK after restored
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT lb.block_id, lb.cert_id, c.grade "
            "FROM ledger_blocks lb JOIN certificates c ON c.cert_id = lb.cert_id "
            "ORDER BY lb.block_id ASC LIMIT 1;"
        )
        row = cur.fetchone()
    finally:
        conn.close()

    if row:
        _block_id, cert_id, orig_grade = row
        conn = get_connection()
        try:
            cur = conn.cursor()
            cur.execute("UPDATE certificates SET grade = 9.99 WHERE cert_id = %s;", (cert_id,))
            conn.commit()
        finally:
            conn.close()

        try:
            resp_bad = client.post("/auditor/chain")
            assert resp_bad.status_code == 200
            assert b"Chain broken" in resp_bad.data, "Expected 'Chain broken' banner after tamper"
        finally:
            conn = get_connection()
            try:
                cur = conn.cursor()
                cur.execute("UPDATE certificates SET grade = %s WHERE cert_id = %s;", (orig_grade, cert_id))
                conn.commit()
            finally:
                conn.close()

        resp_ok = client.post("/auditor/chain")
        assert resp_ok.status_code == 200
        assert b"Chain OK" in resp_ok.data, "Expected 'Chain OK' banner after restore"
        print("PASS  /auditor/chain reports broken chain on tamper and Chain OK after restore")


if __name__ == "__main__":
    run_tests()
    print("All test_access.py checks passed!")
