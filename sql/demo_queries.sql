-- =============================================================================
-- sql/demo_queries.sql
-- DBMS Viva / Demonstration Queries for cert_verification
-- Run piece by piece in MySQL Workbench or the mysql CLI.
-- Risky / error-producing statements are commented or wrapped in transactions.
-- =============================================================================

USE cert_verification;

-- -----------------------------------------------------------------------------
-- 1. INNER JOIN and LEFT JOIN
-- Concept: INNER JOIN returns only matching rows; LEFT JOIN preserves all rows
--          from the left table even when no matching row exists on the right.
-- Expected output:
--   1a: One row per issued certificate with student_name and institution_name.
--   1b: Institutions that have issued 0 certificates (count = 0).
-- -----------------------------------------------------------------------------
SELECT
    c.cert_id,
    s.name AS student_name,
    i.name AS institution_name,
    c.course_name,
    c.grade,
    c.issue_date
FROM certificates c
INNER JOIN students s ON s.student_id = c.student_id
INNER JOIN institutions i ON i.institution_id = c.institution_id
ORDER BY c.cert_id DESC
LIMIT 20;

SELECT
    i.institution_id,
    i.name AS institution_name,
    COUNT(c.cert_id) AS cert_count
FROM institutions i
LEFT JOIN certificates c ON c.institution_id = i.institution_id
GROUP BY i.institution_id, i.name
HAVING COUNT(c.cert_id) = 0;

-- -----------------------------------------------------------------------------
-- 2. GROUP BY with HAVING
-- Concept: Filter aggregated groups after COUNT() using HAVING.
-- Expected output: Institutions that issued > 20 certificates in the last 30 days.
-- -----------------------------------------------------------------------------
SELECT
    i.institution_id,
    i.name AS institution_name,
    COUNT(c.cert_id) AS recent_certs
FROM institutions i
JOIN certificates c ON c.institution_id = i.institution_id
WHERE c.issued_at >= NOW() - INTERVAL 30 DAY
GROUP BY i.institution_id, i.name
HAVING COUNT(c.cert_id) > 20
ORDER BY recent_certs DESC;

-- -----------------------------------------------------------------------------
-- 3. Correlated Subquery
-- Concept: Compare each row's grade against the average grade of its own course.
-- Expected output: Certificates whose grade exceeds their course average.
-- -----------------------------------------------------------------------------
SELECT
    c.cert_id,
    c.course_name,
    c.grade
FROM certificates c
WHERE c.grade > (
    SELECT AVG(c2.grade)
    FROM certificates c2
    WHERE c2.course_name = c.course_name
)
ORDER BY c.course_name, c.grade DESC
LIMIT 25;

-- -----------------------------------------------------------------------------
-- 4. Window Functions: RANK() and LAG()
-- Concept: Analytic functions over partitions/orderings without collapsing rows.
-- Expected output:
--   4a: Institutions ranked 1..N by total certificates issued.
--   4b: Each ledger block alongside the previous block's block_hash and a link check.
-- -----------------------------------------------------------------------------
SELECT
    i.institution_id,
    i.name AS institution_name,
    COUNT(c.cert_id) AS total_certs,
    RANK() OVER (ORDER BY COUNT(c.cert_id) DESC) AS volume_rank
FROM institutions i
LEFT JOIN certificates c ON c.institution_id = i.institution_id
GROUP BY i.institution_id, i.name;

SELECT
    block_id,
    cert_id,
    prev_hash,
    LAG(block_hash, 1, REPEAT('0', 64)) OVER (ORDER BY block_id ASC) AS expected_prev_hash,
    (prev_hash = LAG(block_hash, 1, REPEAT('0', 64)) OVER (ORDER BY block_id ASC)) AS link_ok
FROM ledger_blocks
ORDER BY block_id ASC
LIMIT 25;

-- -----------------------------------------------------------------------------
-- 5. Common Table Expression (CTE)
-- Concept: WITH clause defines a named temporary result set for daily issuance.
-- Expected output: Calendar day, institution_name, and certificates issued that day.
-- -----------------------------------------------------------------------------
WITH daily_issuance AS (
    SELECT
        institution_id,
        DATE(issued_at) AS issue_day,
        COUNT(*) AS certs_issued
    FROM certificates
    GROUP BY institution_id, DATE(issued_at)
)
SELECT
    d.issue_day,
    i.name AS institution_name,
    d.certs_issued
FROM daily_issuance d
JOIN institutions i ON i.institution_id = d.institution_id
ORDER BY d.issue_day DESC, d.certs_issued DESC
LIMIT 30;

-- -----------------------------------------------------------------------------
-- 6. View Usage
-- Concept: Query pre-built views v_certificate_status and v_institution_stats.
-- Expected output:
--   6a: Certificate status rows with student, institution, and revoked ('yes'/'no').
--   6b: Per-institution totals (issued, revoked, flagged anomalous).
-- -----------------------------------------------------------------------------
SELECT * FROM v_certificate_status ORDER BY cert_id DESC LIMIT 15;
SELECT * FROM v_institution_stats ORDER BY total_certificates DESC;

-- -----------------------------------------------------------------------------
-- 7. Transaction Demo (Atomicity & ROLLBACK)
-- Concept: Changes inside a transaction are visible to the session but undone on ROLLBACK.
-- Expected output: First SELECT shows the new row; second SELECT returns empty set.
-- -----------------------------------------------------------------------------
START TRANSACTION;
INSERT INTO certificates (student_id, institution_id, course_name, grade, issue_date)
VALUES (1, 1, 'TX Demo Course', 8.50, '2026-01-01 00:00:00');
SELECT cert_id, course_name, grade FROM certificates WHERE cert_id = LAST_INSERT_ID();
ROLLBACK;
SELECT cert_id, course_name, grade FROM certificates WHERE course_name = 'TX Demo Course';

-- -----------------------------------------------------------------------------
-- 8. Locking Demo (Two Terminals: Pessimistic Row Lock with FOR UPDATE)
-- Concept: Prevents race conditions on ledger_blocks tip when two registrars
--          issue concurrently.
-- Observe: Session B blocks/waits until Session A executes COMMIT or ROLLBACK.
-- -----------------------------------------------------------------------------
-- [Terminal / Session A]:
-- START TRANSACTION;
-- SELECT block_id, block_hash FROM ledger_blocks ORDER BY block_id DESC LIMIT 1 FOR UPDATE;
-- (Do NOT commit yet; switch to Terminal B.)

-- [Terminal / Session B]:
-- START TRANSACTION;
-- SELECT block_id, block_hash FROM ledger_blocks ORDER BY block_id DESC LIMIT 1 FOR UPDATE;
-- (Session B hangs waiting for Session A's lock. Now run COMMIT in Session A and watch B proceed.)
-- COMMIT;

-- -----------------------------------------------------------------------------
-- 9. Index Demo (EXPLAIN before and after dropping composite index)
-- Concept: Compare 'type' (range vs ALL), 'key' (idx_certificates_inst_issued vs NULL),
--          and 'rows' (few vs full table scan).
-- -----------------------------------------------------------------------------
EXPLAIN
SELECT cert_id, course_name, issued_at
FROM certificates
WHERE institution_id = 1
  AND issued_at >= NOW() - INTERVAL 30 DAY;

-- Run step-by-step to observe the difference without the index:
-- DROP INDEX idx_certificates_inst_issued ON certificates;
-- EXPLAIN
-- SELECT cert_id, course_name, issued_at
-- FROM certificates
-- WHERE institution_id = 1
--   AND issued_at >= NOW() - INTERVAL 30 DAY;
-- CREATE INDEX idx_certificates_inst_issued ON certificates(institution_id, issued_at);

-- -----------------------------------------------------------------------------
-- 10. Trigger Demo (Append-only ledger_blocks)
-- Concept: BEFORE UPDATE / BEFORE DELETE triggers raise SQLSTATE '45000' (Error 1644).
-- Expected output: ERROR 1644 (45000): ledger_blocks is append-only
-- -----------------------------------------------------------------------------
-- UPDATE ledger_blocks SET block_hash = REPEAT('0', 64) WHERE block_id = 1;
-- DELETE FROM ledger_blocks WHERE block_id = 1;

-- -----------------------------------------------------------------------------
-- 11. Stored Procedure: sp_institution_report
-- Concept: Encapsulate parameterized reporting logic in a stored procedure.
-- Expected output: Single row with issued_count, revoked_count, flagged_count.
-- -----------------------------------------------------------------------------
DELIMITER $$

DROP PROCEDURE IF EXISTS sp_institution_report$$
CREATE PROCEDURE sp_institution_report(IN inst INT)
BEGIN
    SELECT
        i.institution_id,
        i.name AS institution_name,
        COUNT(DISTINCT c.cert_id) AS issued_count,
        COUNT(DISTINCT r.cert_id) AS revoked_count,
        COUNT(DISTINCT CASE WHEN a.is_anomaly = 1 THEN c.cert_id END) AS flagged_count
    FROM institutions i
    LEFT JOIN certificates c ON c.institution_id = i.institution_id
    LEFT JOIN revocations r ON r.cert_id = c.cert_id
    LEFT JOIN anomaly_scores a ON a.cert_id = c.cert_id
    WHERE i.institution_id = inst
    GROUP BY i.institution_id, i.name;
END$$

DELIMITER ;

CALL sp_institution_report(1);

-- -----------------------------------------------------------------------------
-- 12. Constraint Demo (Foreign Key & CHECK violations)
-- Concept: Declarative integrity constraints reject invalid rows at the DB layer.
-- Expected output:
--   12a: ERROR 1452 (23000): Cannot add or update a child row: a foreign key constraint fails
--   12b: ERROR 3819 (HY000): Check constraint 'chk_certificates_grade_not_empty' is violated
-- -----------------------------------------------------------------------------
-- 12a. Foreign key violation (non-existent student_id = 999999):
-- INSERT INTO certificates (student_id, institution_id, course_name, grade, issue_date)
-- VALUES (999999, 1, 'FK Fail', 8.00, '2026-01-01 00:00:00');

-- 12b. CHECK constraint violation (grade IS NULL):
-- INSERT INTO certificates (student_id, institution_id, course_name, grade, issue_date)
-- VALUES (1, 1, 'CHECK Fail', NULL, '2026-01-01 00:00:00');
