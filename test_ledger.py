"""
test_ledger.py
Tests ledger.issue_with_ledger, ledger.verify_chain, and the append-only trigger on ledger_blocks.
Cleans up all test rows and credential files it creates.
"""

import datetime
import os
import mysql.connector

from db_connect import get_connection
from ledger import issue_with_ledger, verify_chain


def run_test():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT student_id FROM students ORDER BY student_id ASC LIMIT 1;")
    student_id = cur.fetchone()[0]
    cur.execute("SELECT institution_id FROM institutions ORDER BY institution_id ASC LIMIT 1;")
    institution_id = cur.fetchone()[0]
    conn.close()

    created_certs = []
    try:
        # 1. Issue 3 certificates via issue_with_ledger
        for i in range(3):
            cid = issue_with_ledger(
                student_id=student_id,
                institution_id=institution_id,
                course_name=f"Ledger Test Course {i + 1}",
                grade=8.50 + i * 0.10,
                issue_date=datetime.datetime(2026, 1, 10 + i, 12, 0, 0),
                user_id=None,
            )
            created_certs.append(cid)

        res = verify_chain()
        assert res["ok"] is True, f"Expected ok=True, got {res}"
        print(f"PASS  3 certificates issued; verify_chain() ok=True (total_blocks={res['total_blocks']})")

        # Find the block_id for the second certificate
        target_cert_id = created_certs[1]
        conn = get_connection()
        cur = conn.cursor()
        cur.execute("SELECT block_id FROM ledger_blocks WHERE cert_id = %s;", (target_cert_id,))
        target_block_id = cur.fetchone()[0]

        # 2. Tamper with that certificate's grade directly
        cur.execute("SELECT grade FROM certificates WHERE cert_id = %s;", (target_cert_id,))
        original_grade = cur.fetchone()[0]
        cur.execute("UPDATE certificates SET grade = 9.99 WHERE cert_id = %s;", (target_cert_id,))
        conn.commit()
        conn.close()

        res_bad = verify_chain()
        assert res_bad["ok"] is False, f"Expected ok=False after tamper, got {res_bad}"
        assert res_bad["first_bad_block"] == target_block_id, (
            f"Expected first_bad_block={target_block_id}, got {res_bad['first_bad_block']}"
        )
        assert res_bad["reason"] == "certificate data changed", f"Unexpected reason: {res_bad}"
        print(f"PASS  Tamper detected at block_id={target_block_id} ({res_bad['reason']})")

        # 3. Restore the grade and assert verify_chain() is ok again
        conn = get_connection()
        cur = conn.cursor()
        cur.execute(
            "UPDATE certificates SET grade = %s WHERE cert_id = %s;",
            (original_grade, target_cert_id),
        )
        conn.commit()
        conn.close()

        res_restored = verify_chain()
        assert res_restored["ok"] is True, f"Expected ok=True after restore, got {res_restored}"
        print("PASS  Grade restored; verify_chain() ok=True again")

        # 4. Confirm direct UPDATE on ledger_blocks raises an error (append-only trigger)
        conn = get_connection()
        cur = conn.cursor()
        update_blocked = False
        try:
            cur.execute(
                "UPDATE ledger_blocks SET block_hash = %s WHERE block_id = %s;",
                ("0" * 64, target_block_id),
            )
            conn.commit()
        except mysql.connector.Error as err:
            update_blocked = True
            conn.rollback()
            print(f"PASS  Direct UPDATE on ledger_blocks blocked: {err.msg}")
        finally:
            conn.close()

        assert update_blocked, "Expected direct UPDATE on ledger_blocks to raise an error!"

    finally:
        # Clean up test rows and generated credential files
        if created_certs:
            placeholders = ", ".join(["%s"] * len(created_certs))
            conn = get_connection()
            cur = conn.cursor()
            cur.execute("SET FOREIGN_KEY_CHECKS=0;")
            try:
                try:
                    cur.execute(
                        f"DELETE FROM ledger_blocks WHERE cert_id IN ({placeholders});",
                        tuple(created_certs),
                    )
                except mysql.connector.Error:
                    # ledger_blocks is append-only (BEFORE DELETE trigger blocks deletes)
                    pass
                cur.execute(
                    f"DELETE FROM credentials WHERE cert_id IN ({placeholders});",
                    tuple(created_certs),
                )
                cur.execute(
                    f"DELETE FROM audit_log WHERE entity = 'certificates' AND entity_id IN ({', '.join(['%s'] * len(created_certs))});",
                    tuple(str(c) for c in created_certs),
                )
                cur.execute(
                    f"DELETE FROM certificates WHERE cert_id IN ({placeholders});",
                    tuple(created_certs),
                )
                conn.commit()
            finally:
                cur.execute("SET FOREIGN_KEY_CHECKS=1;")
                conn.close()

            for cid in created_certs:
                cred_file = os.path.join("credentials", f"credential_{cid}.json")
                if os.path.exists(cred_file):
                    os.remove(cred_file)


if __name__ == "__main__":
    run_test()
    print("All test_ledger.py checks passed!")
