"""
ledger.py
Hash-chained certificate issuance, full-chain verification, and one-time rebuild.
Reuses build_hash_input and compute_hash from issue_certificate.py.
"""

import datetime
import os
from typing import Any, Dict, Optional

from db_connect import get_connection
from issue_certificate import GENESIS_HASH, build_hash_input, compute_hash
from issue_signed_certificate import sign_certificate


def _normalize_issue_date(issue_date: Any) -> Any:
    """Ensure date objects match MySQL DATETIME stringification (YYYY-MM-DD HH:MM:SS)."""
    if isinstance(issue_date, datetime.date) and not isinstance(issue_date, datetime.datetime):
        return datetime.datetime.combine(issue_date, datetime.time.min)
    return issue_date


def issue_with_ledger(
    student_id: int,
    institution_id: int,
    course_name: str,
    grade: float,
    issue_date: Any,
    user_id: Optional[int] = None,
    issued_at: Optional[Any] = None,
) -> int:
    """
    Atomically insert a certificate, append its ledger_blocks entry, and write
    an audit_log row ('ISSUE_WITH_LEDGER'), then sign the certificate.
    """
    norm_date = _normalize_issue_date(issue_date)
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT block_hash FROM ledger_blocks ORDER BY block_id DESC LIMIT 1 FOR UPDATE;"
        )
        row = cur.fetchone()
        prev_hash = row[0] if row else GENESIS_HASH

        if issued_at is not None:
            cur.execute(
                """
                INSERT INTO certificates
                    (student_id, institution_id, course_name, grade, issue_date, issued_by_user_id, issued_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s);
                """,
                (student_id, institution_id, course_name, grade, norm_date, user_id, issued_at),
            )
        else:
            cur.execute(
                """
                INSERT INTO certificates
                    (student_id, institution_id, course_name, grade, issue_date, issued_by_user_id)
                VALUES (%s, %s, %s, %s, %s, %s);
                """,
                (student_id, institution_id, course_name, grade, norm_date, user_id),
            )
        cert_id = cur.lastrowid

        
        cur.execute(
            "SELECT student_id, institution_id, course_name, grade, issue_date "
            "FROM certificates WHERE cert_id = %s;",
            (cert_id,),
        )
        stored = cur.fetchone()
        new_hash = compute_hash(*stored, prev_hash)

        cur.execute(
            """
            INSERT INTO ledger_blocks (cert_id, block_hash, prev_hash)
            VALUES (%s, %s, %s);
            """,
            (cert_id, new_hash, prev_hash),
        )

        cur.execute(
            """
            INSERT INTO audit_log (user_id, action, entity, entity_id, details)
            VALUES (%s, %s, %s, %s, %s);
            """,
            (
                user_id,
                "ISSUE_WITH_LEDGER",
                "certificates",
                str(cert_id),
                f"institution_id={institution_id}, student_id={student_id}, course_name={course_name}",
            ),
        )

        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    sign_certificate(cert_id, institution_id)
    return cert_id


def verify_chain() -> Dict[str, Any]:
    """
    Walk every block in ledger_blocks in order, verifying both the chain link
    (prev_hash == previous block's block_hash) and the certificate data hash.
    """
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT
                lb.block_id,
                lb.cert_id,
                lb.block_hash,
                lb.prev_hash,
                LAG(lb.block_hash) OVER (ORDER BY lb.block_id ASC) AS expected_prev_hash,
                c.student_id,
                c.institution_id,
                c.course_name,
                c.grade,
                c.issue_date
            FROM ledger_blocks lb
            LEFT JOIN certificates c ON c.cert_id = lb.cert_id
            ORDER BY lb.block_id ASC;
            """
        )
        rows = cur.fetchall()
    finally:
        conn.close()

    total_blocks = len(rows)
    for (
        block_id,
        _cert_id,
        block_hash,
        prev_hash,
        expected_prev_hash,
        student_id,
        institution_id,
        course_name,
        grade,
        issue_date,
    ) in rows:
        expected_prev = expected_prev_hash if expected_prev_hash is not None else GENESIS_HASH
        if prev_hash != expected_prev:
            return {
                "ok": False,
                "total_blocks": total_blocks,
                "first_bad_block": block_id,
                "reason": "chain link broken",
            }

            if student_id is None:
                return {
                    "ok": False,
                    "total_blocks": total_blocks,
                    "first_bad_block": block_id,
                    "reason": "certificate missing",
                }

        recomputed = compute_hash(
            student_id, institution_id, course_name, grade, issue_date, prev_hash
        )
        if recomputed != block_hash:
            return {
                "ok": False,
                "total_blocks": total_blocks,
                "first_bad_block": block_id,
                "reason": "certificate data changed",
            }

    return {
        "ok": True,
        "total_blocks": total_blocks,
        "first_bad_block": None,
        "reason": None,
    }


def rebuild_ledger_from_certificates() -> int:
    """
    One-time migration helper: truncate ledger_blocks and rebuild the hash chain
    from all existing rows in certificates ordered by cert_id.
    Requires ALLOW_LEDGER_REBUILD=1 in the environment.
    """
    if os.environ.get("ALLOW_LEDGER_REBUILD") != "1":
        raise RuntimeError(
            "Refusing to rebuild ledger: set ALLOW_LEDGER_REBUILD=1 to allow."
        )

    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute("SET FOREIGN_KEY_CHECKS=0;")
        try:
            cur.execute("TRUNCATE TABLE ledger_blocks;")
        finally:
            cur.execute("SET FOREIGN_KEY_CHECKS=1;")

        cur.execute(
            """
            SELECT cert_id, student_id, institution_id, course_name, grade, issue_date
            FROM certificates
            ORDER BY cert_id ASC;
            """
        )
        certs = cur.fetchall()

        prev_hash = GENESIS_HASH
        count = 0
        for cert_id, student_id, institution_id, course_name, grade, issue_date in certs:
            new_hash = compute_hash(
                student_id, institution_id, course_name, grade, issue_date, prev_hash
            )
            cur.execute(
                """
                INSERT INTO ledger_blocks (cert_id, block_hash, prev_hash)
                VALUES (%s, %s, %s);
                """,
                (cert_id, new_hash, prev_hash),
            )
            prev_hash = new_hash
            count += 1

        conn.commit()
        print(f"Rebuilt ledger_blocks with {count} blocks.")
        return count
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
