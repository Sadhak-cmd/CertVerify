-- =============================================================================
-- sql/migration_01.sql
-- Safe, non-destructive schema migration for cert_verification.
-- Does NOT modify existing table data and does NOT drop any existing objects.
-- =============================================================================

-- -----------------------------------------------------------------------------
-- 1. ALTER certificates: add issued_at and issued_by_user_id (if missing)
-- -----------------------------------------------------------------------------
SET @col_exists := (
    SELECT COUNT(*)
    FROM INFORMATION_SCHEMA.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE()
      AND TABLE_NAME = 'certificates'
      AND COLUMN_NAME = 'issued_at'
);
SET @sql := IF(
    @col_exists = 0,
    'ALTER TABLE certificates ADD COLUMN issued_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP',
    'SELECT ''certificates.issued_at already exists, skipping'' AS info'
);
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @col_exists := (
    SELECT COUNT(*)
    FROM INFORMATION_SCHEMA.COLUMNS
    WHERE TABLE_SCHEMA = DATABASE()
      AND TABLE_NAME = 'certificates'
      AND COLUMN_NAME = 'issued_by_user_id'
);
SET @sql := IF(
    @col_exists = 0,
    'ALTER TABLE certificates ADD COLUMN issued_by_user_id INT NULL',
    'SELECT ''certificates.issued_by_user_id already exists, skipping'' AS info'
);
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

-- -----------------------------------------------------------------------------
-- 2. CREATE TABLE IF NOT EXISTS users
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    user_id        INT AUTO_INCREMENT PRIMARY KEY,
    username       VARCHAR(50) NOT NULL UNIQUE,
    password_hash  VARCHAR(255) NOT NULL,
    role           ENUM('registrar', 'student', 'auditor') NOT NULL,
    institution_id INT NULL,
    student_id     INT NULL,
    created_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_users_institution
        FOREIGN KEY (institution_id) REFERENCES institutions(institution_id),
    CONSTRAINT fk_users_student
        FOREIGN KEY (student_id) REFERENCES students(student_id),
    CONSTRAINT chk_users_role_links
        CHECK (
            (role <> 'registrar' OR institution_id IS NOT NULL)
            AND (role <> 'student' OR student_id IS NOT NULL)
        )
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- -----------------------------------------------------------------------------
-- 3. CREATE TABLE IF NOT EXISTS audit_log
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_log (
    log_id     BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id    INT NULL,
    action     VARCHAR(50) NOT NULL,
    entity     VARCHAR(50) NULL,
    entity_id  VARCHAR(64) NULL,
    details    TEXT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_audit_log_user
        FOREIGN KEY (user_id) REFERENCES users(user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- -----------------------------------------------------------------------------
-- 4. CREATE TABLE IF NOT EXISTS anomaly_scores
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS anomaly_scores (
    cert_id       INT NOT NULL PRIMARY KEY,
    score         DOUBLE NOT NULL,
    is_anomaly    TINYINT(1) NOT NULL,
    reasons       VARCHAR(255) NULL,
    model_version VARCHAR(30) NOT NULL,
    scored_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_anomaly_scores_cert
        FOREIGN KEY (cert_id) REFERENCES certificates(cert_id)
        ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;

-- -----------------------------------------------------------------------------
-- 5. CHECK constraints on certificates (only if not already present / no conflicts)
-- -----------------------------------------------------------------------------
-- 5a. certificates.grade not empty (for DECIMAL(4,2), ensure grade IS NOT NULL)
SET @chk_exists := (
    SELECT COUNT(*)
    FROM INFORMATION_SCHEMA.TABLE_CONSTRAINTS
    WHERE CONSTRAINT_SCHEMA = DATABASE()
      AND TABLE_NAME = 'certificates'
      AND CONSTRAINT_NAME = 'chk_certificates_grade_not_empty'
      AND CONSTRAINT_TYPE = 'CHECK'
);
SET @null_grades := (
    SELECT COUNT(*)
    FROM certificates
    WHERE grade IS NULL
);
SET @sql := IF(
    @chk_exists = 0 AND @null_grades = 0,
    'ALTER TABLE certificates ADD CONSTRAINT chk_certificates_grade_not_empty CHECK (grade IS NOT NULL)',
    'SELECT ''Skipping chk_certificates_grade_not_empty (already exists or conflicting NULL grade rows)'' AS info'
);
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

-- 5b. certificates.issue_date <= CURDATE()
-- SKIPPED: MySQL 8.0+ / 9.x disallows non-deterministic functions such as CURDATE()
-- in CHECK constraints (ERROR 3814: An expression of a check constraint contains
-- disallowed function: curdate). Additionally, issue_date is DATETIME while
-- CURDATE() evaluates to midnight DATE. Enforce this rule in application logic or
-- a BEFORE INSERT/UPDATE trigger if needed.

-- -----------------------------------------------------------------------------
-- 6. Indexes (CREATE INDEX only if each index does not already exist)
-- -----------------------------------------------------------------------------
SET @idx_exists := (
    SELECT COUNT(*)
    FROM INFORMATION_SCHEMA.STATISTICS
    WHERE TABLE_SCHEMA = DATABASE()
      AND TABLE_NAME = 'certificates'
      AND INDEX_NAME = 'idx_certificates_inst_issued'
);
SET @sql := IF(
    @idx_exists = 0,
    'CREATE INDEX idx_certificates_inst_issued ON certificates(institution_id, issued_at)',
    'SELECT ''idx_certificates_inst_issued already exists, skipping'' AS info'
);
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @idx_exists := (
    SELECT COUNT(*)
    FROM INFORMATION_SCHEMA.STATISTICS
    WHERE TABLE_SCHEMA = DATABASE()
      AND TABLE_NAME = 'certificates'
      AND INDEX_NAME = 'idx_certificates_student_id'
);
SET @sql := IF(
    @idx_exists = 0,
    'CREATE INDEX idx_certificates_student_id ON certificates(student_id)',
    'SELECT ''idx_certificates_student_id already exists, skipping'' AS info'
);
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @idx_exists := (
    SELECT COUNT(*)
    FROM INFORMATION_SCHEMA.STATISTICS
    WHERE TABLE_SCHEMA = DATABASE()
      AND TABLE_NAME = 'audit_log'
      AND INDEX_NAME = 'idx_audit_log_created_at'
);
SET @sql := IF(
    @idx_exists = 0,
    'CREATE INDEX idx_audit_log_created_at ON audit_log(created_at)',
    'SELECT ''idx_audit_log_created_at already exists, skipping'' AS info'
);
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

SET @idx_exists := (
    SELECT COUNT(*)
    FROM INFORMATION_SCHEMA.STATISTICS
    WHERE TABLE_SCHEMA = DATABASE()
      AND TABLE_NAME = 'anomaly_scores'
      AND INDEX_NAME = 'idx_anomaly_scores_is_anomaly'
);
SET @sql := IF(
    @idx_exists = 0,
    'CREATE INDEX idx_anomaly_scores_is_anomaly ON anomaly_scores(is_anomaly)',
    'SELECT ''idx_anomaly_scores_is_anomaly already exists, skipping'' AS info'
);
PREPARE stmt FROM @sql;
EXECUTE stmt;
DEALLOCATE PREPARE stmt;

-- -----------------------------------------------------------------------------
-- 7. Views: v_certificate_status and v_institution_stats
-- -----------------------------------------------------------------------------
CREATE OR REPLACE VIEW v_certificate_status AS
SELECT
    c.cert_id,
    c.student_id,
    s.name AS student_name,
    s.roll_number,
    c.institution_id,
    i.name AS institution_name,
    c.course_name,
    c.grade,
    c.issue_date,
    c.issued_at,
    CASE
        WHEN r.cert_id IS NOT NULL THEN 'yes'
        ELSE 'no'
    END AS revoked
FROM certificates c
JOIN students s
    ON s.student_id = c.student_id
JOIN institutions i
    ON i.institution_id = c.institution_id
LEFT JOIN (
    SELECT DISTINCT cert_id
    FROM revocations
) r
    ON r.cert_id = c.cert_id;

CREATE OR REPLACE VIEW v_institution_stats AS
SELECT
    i.institution_id,
    i.name AS institution_name,
    COUNT(DISTINCT c.cert_id) AS total_certificates,
    COUNT(DISTINCT r.cert_id) AS revoked_certificates,
    COUNT(DISTINCT CASE WHEN a.is_anomaly = 1 THEN c.cert_id END) AS anomalous_certificates
FROM institutions i
LEFT JOIN certificates c
    ON c.institution_id = i.institution_id
LEFT JOIN revocations r
    ON r.cert_id = c.cert_id
LEFT JOIN anomaly_scores a
    ON a.cert_id = c.cert_id
GROUP BY i.institution_id, i.name;

-- -----------------------------------------------------------------------------
-- 8. Triggers on ledger_blocks: enforce append-only (block UPDATE and DELETE)
-- -----------------------------------------------------------------------------
DELIMITER $$

CREATE TRIGGER trg_ledger_blocks_no_update
BEFORE UPDATE ON ledger_blocks
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'ledger_blocks is append-only';
END$$

CREATE TRIGGER trg_ledger_blocks_no_delete
BEFORE DELETE ON ledger_blocks
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'ledger_blocks is append-only';
END$$

-- -----------------------------------------------------------------------------
-- 9. Trigger on certificates AFTER INSERT: log CERT_ISSUED to audit_log
-- -----------------------------------------------------------------------------
CREATE TRIGGER trg_certificates_after_insert
AFTER INSERT ON certificates
FOR EACH ROW
BEGIN
    INSERT INTO audit_log (user_id, action, entity, entity_id, details)
    VALUES (
        NEW.issued_by_user_id,
        'CERT_ISSUED',
        'certificates',
        CAST(NEW.cert_id AS CHAR),
        CONCAT(
            'institution_id=', NEW.institution_id,
            ', student_id=', NEW.student_id,
            ', course_name=', NEW.course_name
        )
    );
END$$

DELIMITER ;
