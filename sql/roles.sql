-- =============================================================================
-- sql/roles.sql
-- MySQL 8 least-privilege roles and demo database users for cert_verification.
-- Do NOT run with real production passwords; replace placeholders before use.
-- =============================================================================

-- -----------------------------------------------------------------------------
-- 1. Create roles
-- -----------------------------------------------------------------------------
CREATE ROLE IF NOT EXISTS
    'app_registrar',
    'app_student_reader',
    'app_auditor',
    'app_verifier';

-- -----------------------------------------------------------------------------
-- 2. Grant least-privilege permissions per role (no UPDATE/DELETE on ledger_blocks)
-- -----------------------------------------------------------------------------

-- Registrar: issue & revoke certificates, append to ledger_blocks, read lookup tables
GRANT SELECT, INSERT ON cert_verification.certificates  TO 'app_registrar';
GRANT SELECT, INSERT ON cert_verification.ledger_blocks TO 'app_registrar';
GRANT SELECT, INSERT ON cert_verification.revocations   TO 'app_registrar';
GRANT SELECT         ON cert_verification.institutions  TO 'app_registrar';
GRANT SELECT         ON cert_verification.students      TO 'app_registrar';

-- Student reader: read-only access to the v_certificate_status view only
GRANT SELECT ON cert_verification.v_certificate_status TO 'app_student_reader';

-- Auditor: read-only across all tables/views + append to audit_log
GRANT SELECT ON cert_verification.*         TO 'app_auditor';
GRANT INSERT ON cert_verification.audit_log TO 'app_auditor';

-- Verifier: read-only on certificates, revocations, and institutions
GRANT SELECT ON cert_verification.certificates TO 'app_verifier';
GRANT SELECT ON cert_verification.revocations  TO 'app_verifier';
GRANT SELECT ON cert_verification.institutions TO 'app_verifier';

-- -----------------------------------------------------------------------------
-- 3. Demo MySQL users (placeholder passwords — change before any real deployment)
-- -----------------------------------------------------------------------------
CREATE USER IF NOT EXISTS 'demo_registrar'@'localhost' IDENTIFIED BY 'CHANGE_ME_REGISTRAR';
CREATE USER IF NOT EXISTS 'demo_student'@'localhost'   IDENTIFIED BY 'CHANGE_ME_STUDENT';
CREATE USER IF NOT EXISTS 'demo_auditor'@'localhost'   IDENTIFIED BY 'CHANGE_ME_AUDITOR';
CREATE USER IF NOT EXISTS 'demo_verifier'@'localhost'  IDENTIFIED BY 'CHANGE_ME_VERIFIER';

GRANT 'app_registrar'      TO 'demo_registrar'@'localhost';
GRANT 'app_student_reader' TO 'demo_student'@'localhost';
GRANT 'app_auditor'        TO 'demo_auditor'@'localhost';
GRANT 'app_verifier'       TO 'demo_verifier'@'localhost';

SET DEFAULT ROLE 'app_registrar'      TO 'demo_registrar'@'localhost';
SET DEFAULT ROLE 'app_student_reader' TO 'demo_student'@'localhost';
SET DEFAULT ROLE 'app_auditor'        TO 'demo_auditor'@'localhost';
SET DEFAULT ROLE 'app_verifier'       TO 'demo_verifier'@'localhost';

FLUSH PRIVILEGES;

-- -----------------------------------------------------------------------------
-- 4. Demonstration / verification statements
-- -----------------------------------------------------------------------------
-- SHOW GRANTS FOR 'app_registrar';
-- SHOW GRANTS FOR 'app_student_reader';
-- SHOW GRANTS FOR 'app_auditor';
-- SHOW GRANTS FOR 'app_verifier';
--
-- SHOW GRANTS FOR 'demo_registrar'@'localhost' USING 'app_registrar';
-- SHOW GRANTS FOR 'demo_student'@'localhost'   USING 'app_student_reader';
-- SHOW GRANTS FOR 'demo_auditor'@'localhost'   USING 'app_auditor';
-- SHOW GRANTS FOR 'demo_verifier'@'localhost'  USING 'app_verifier';
