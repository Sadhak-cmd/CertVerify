-- MySQL dump 10.13  Distrib 9.1.0, for macos14 (x86_64)
--
-- Host: localhost    Database: cert_verification
-- ------------------------------------------------------
-- Server version	9.1.0

/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;
/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;
/*!50503 SET NAMES utf8mb4 */;
/*!40103 SET @OLD_TIME_ZONE=@@TIME_ZONE */;
/*!40103 SET TIME_ZONE='+00:00' */;
/*!40014 SET @OLD_UNIQUE_CHECKS=@@UNIQUE_CHECKS, UNIQUE_CHECKS=0 */;
/*!40014 SET @OLD_FOREIGN_KEY_CHECKS=@@FOREIGN_KEY_CHECKS, FOREIGN_KEY_CHECKS=0 */;
/*!40101 SET @OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;
/*!40111 SET @OLD_SQL_NOTES=@@SQL_NOTES, SQL_NOTES=0 */;

--
-- Table structure for table `anomaly_flags`
--

DROP TABLE IF EXISTS `anomaly_flags`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `anomaly_flags` (
  `flag_id` int NOT NULL AUTO_INCREMENT,
  `cert_id` int NOT NULL,
  `anomaly_score` decimal(6,4) DEFAULT NULL,
  `flagged` tinyint(1) DEFAULT '0',
  `reason` varchar(255) DEFAULT NULL,
  `checked_at` datetime DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`flag_id`),
  KEY `cert_id` (`cert_id`),
  CONSTRAINT `anomaly_flags_ibfk_1` FOREIGN KEY (`cert_id`) REFERENCES `certificates` (`cert_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `anomaly_scores`
--

DROP TABLE IF EXISTS `anomaly_scores`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `anomaly_scores` (
  `cert_id` int NOT NULL,
  `score` double NOT NULL,
  `is_anomaly` tinyint(1) NOT NULL,
  `reasons` varchar(255) DEFAULT NULL,
  `model_version` varchar(30) NOT NULL,
  `scored_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`cert_id`),
  KEY `idx_anomaly_scores_is_anomaly` (`is_anomaly`),
  CONSTRAINT `fk_anomaly_scores_cert` FOREIGN KEY (`cert_id`) REFERENCES `certificates` (`cert_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `audit_log`
--

DROP TABLE IF EXISTS `audit_log`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `audit_log` (
  `log_id` bigint NOT NULL AUTO_INCREMENT,
  `user_id` int DEFAULT NULL,
  `action` varchar(50) NOT NULL,
  `entity` varchar(50) DEFAULT NULL,
  `entity_id` varchar(64) DEFAULT NULL,
  `details` text,
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`log_id`),
  KEY `fk_audit_log_user` (`user_id`),
  KEY `idx_audit_log_created_at` (`created_at`),
  CONSTRAINT `fk_audit_log_user` FOREIGN KEY (`user_id`) REFERENCES `users` (`user_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `certificates`
--

DROP TABLE IF EXISTS `certificates`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `certificates` (
  `cert_id` int NOT NULL AUTO_INCREMENT,
  `student_id` int NOT NULL,
  `institution_id` int NOT NULL,
  `course_name` varchar(255) NOT NULL,
  `grade` decimal(4,2) DEFAULT NULL,
  `issue_date` datetime NOT NULL,
  `issued_at` datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `issued_by_user_id` int DEFAULT NULL,
  PRIMARY KEY (`cert_id`),
  KEY `idx_certificates_inst_issued` (`institution_id`,`issued_at`),
  KEY `idx_certificates_student_id` (`student_id`),
  CONSTRAINT `certificates_ibfk_1` FOREIGN KEY (`student_id`) REFERENCES `students` (`student_id`),
  CONSTRAINT `certificates_ibfk_2` FOREIGN KEY (`institution_id`) REFERENCES `institutions` (`institution_id`),
  CONSTRAINT `chk_certificates_grade_not_empty` CHECK ((`grade` is not null))
) ENGINE=InnoDB AUTO_INCREMENT=531 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!50003 SET @saved_cs_client      = @@character_set_client */ ;
/*!50003 SET @saved_cs_results     = @@character_set_results */ ;
/*!50003 SET @saved_col_connection = @@collation_connection */ ;
/*!50003 SET character_set_client  = utf8mb4 */ ;
/*!50003 SET character_set_results = utf8mb4 */ ;
/*!50003 SET collation_connection  = utf8mb4_0900_ai_ci */ ;
/*!50003 SET @saved_sql_mode       = @@sql_mode */ ;
/*!50003 SET sql_mode              = 'ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION' */ ;
DELIMITER ;;
/*!50003 CREATE*/ /*!50017 DEFINER=`root`@`localhost`*/ /*!50003 TRIGGER `trg_certificates_after_insert` AFTER INSERT ON `certificates` FOR EACH ROW BEGIN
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
END */;;
DELIMITER ;
/*!50003 SET sql_mode              = @saved_sql_mode */ ;
/*!50003 SET character_set_client  = @saved_cs_client */ ;
/*!50003 SET character_set_results = @saved_cs_results */ ;
/*!50003 SET collation_connection  = @saved_col_connection */ ;

--
-- Table structure for table `credentials`
--

DROP TABLE IF EXISTS `credentials`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `credentials` (
  `credential_id` int NOT NULL AUTO_INCREMENT,
  `cert_id` int NOT NULL,
  `signature` text NOT NULL,
  `issued_at` datetime DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`credential_id`),
  KEY `cert_id` (`cert_id`),
  CONSTRAINT `credentials_ibfk_1` FOREIGN KEY (`cert_id`) REFERENCES `certificates` (`cert_id`)
) ENGINE=InnoDB AUTO_INCREMENT=526 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `institutions`
--

DROP TABLE IF EXISTS `institutions`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `institutions` (
  `institution_id` int NOT NULL AUTO_INCREMENT,
  `name` varchar(255) NOT NULL,
  `issuer_account` varchar(100) NOT NULL,
  `public_key` text,
  PRIMARY KEY (`institution_id`),
  UNIQUE KEY `issuer_account` (`issuer_account`)
) ENGINE=InnoDB AUTO_INCREMENT=11 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `ledger_blocks`
--

DROP TABLE IF EXISTS `ledger_blocks`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `ledger_blocks` (
  `block_id` int NOT NULL AUTO_INCREMENT,
  `cert_id` int NOT NULL,
  `block_hash` char(64) NOT NULL,
  `prev_hash` char(64) NOT NULL,
  `created_at` datetime DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`block_id`),
  KEY `cert_id` (`cert_id`),
  CONSTRAINT `ledger_blocks_ibfk_1` FOREIGN KEY (`cert_id`) REFERENCES `certificates` (`cert_id`)
) ENGINE=InnoDB AUTO_INCREMENT=13 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;
/*!50003 SET @saved_cs_client      = @@character_set_client */ ;
/*!50003 SET @saved_cs_results     = @@character_set_results */ ;
/*!50003 SET @saved_col_connection = @@collation_connection */ ;
/*!50003 SET character_set_client  = utf8mb4 */ ;
/*!50003 SET character_set_results = utf8mb4 */ ;
/*!50003 SET collation_connection  = utf8mb4_0900_ai_ci */ ;
/*!50003 SET @saved_sql_mode       = @@sql_mode */ ;
/*!50003 SET sql_mode              = 'ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION' */ ;
DELIMITER ;;
/*!50003 CREATE*/ /*!50017 DEFINER=`root`@`localhost`*/ /*!50003 TRIGGER `trg_ledger_blocks_no_update` BEFORE UPDATE ON `ledger_blocks` FOR EACH ROW BEGIN
    SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'ledger_blocks is append-only';
END */;;
DELIMITER ;
/*!50003 SET sql_mode              = @saved_sql_mode */ ;
/*!50003 SET character_set_client  = @saved_cs_client */ ;
/*!50003 SET character_set_results = @saved_cs_results */ ;
/*!50003 SET collation_connection  = @saved_col_connection */ ;
/*!50003 SET @saved_cs_client      = @@character_set_client */ ;
/*!50003 SET @saved_cs_results     = @@character_set_results */ ;
/*!50003 SET @saved_col_connection = @@collation_connection */ ;
/*!50003 SET character_set_client  = utf8mb4 */ ;
/*!50003 SET character_set_results = utf8mb4 */ ;
/*!50003 SET collation_connection  = utf8mb4_0900_ai_ci */ ;
/*!50003 SET @saved_sql_mode       = @@sql_mode */ ;
/*!50003 SET sql_mode              = 'ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION' */ ;
DELIMITER ;;
/*!50003 CREATE*/ /*!50017 DEFINER=`root`@`localhost`*/ /*!50003 TRIGGER `trg_ledger_blocks_no_delete` BEFORE DELETE ON `ledger_blocks` FOR EACH ROW BEGIN
    SIGNAL SQLSTATE '45000'
        SET MESSAGE_TEXT = 'ledger_blocks is append-only';
END */;;
DELIMITER ;
/*!50003 SET sql_mode              = @saved_sql_mode */ ;
/*!50003 SET character_set_client  = @saved_cs_client */ ;
/*!50003 SET character_set_results = @saved_cs_results */ ;
/*!50003 SET collation_connection  = @saved_col_connection */ ;

--
-- Table structure for table `legacy_records`
--

DROP TABLE IF EXISTS `legacy_records`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `legacy_records` (
  `legacy_id` int NOT NULL AUTO_INCREMENT,
  `institution_id` int NOT NULL,
  `student_name` varchar(255) DEFAULT NULL,
  `roll_number` varchar(50) DEFAULT NULL,
  `course_name` varchar(255) DEFAULT NULL,
  `grade` decimal(4,2) DEFAULT NULL,
  `issue_date` date DEFAULT NULL,
  PRIMARY KEY (`legacy_id`),
  KEY `institution_id` (`institution_id`),
  CONSTRAINT `legacy_records_ibfk_1` FOREIGN KEY (`institution_id`) REFERENCES `institutions` (`institution_id`)
) ENGINE=InnoDB AUTO_INCREMENT=254 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `revocations`
--

DROP TABLE IF EXISTS `revocations`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `revocations` (
  `revocation_id` int NOT NULL AUTO_INCREMENT,
  `cert_id` int NOT NULL,
  `reason` varchar(255) DEFAULT NULL,
  `revoked_at` datetime DEFAULT CURRENT_TIMESTAMP,
  `revocation_hash` char(64) NOT NULL,
  `prev_hash` char(64) NOT NULL,
  PRIMARY KEY (`revocation_id`),
  KEY `cert_id` (`cert_id`),
  CONSTRAINT `revocations_ibfk_1` FOREIGN KEY (`cert_id`) REFERENCES `certificates` (`cert_id`)
) ENGINE=InnoDB AUTO_INCREMENT=35 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `students`
--

DROP TABLE IF EXISTS `students`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `students` (
  `student_id` int NOT NULL AUTO_INCREMENT,
  `name` varchar(255) NOT NULL,
  `roll_number` varchar(50) NOT NULL,
  PRIMARY KEY (`student_id`),
  UNIQUE KEY `roll_number` (`roll_number`)
) ENGINE=InnoDB AUTO_INCREMENT=506 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Table structure for table `users`
--

DROP TABLE IF EXISTS `users`;
/*!40101 SET @saved_cs_client     = @@character_set_client */;
/*!50503 SET character_set_client = utf8mb4 */;
CREATE TABLE `users` (
  `user_id` int NOT NULL AUTO_INCREMENT,
  `username` varchar(50) NOT NULL,
  `password_hash` varchar(255) NOT NULL,
  `role` enum('registrar','student','auditor') NOT NULL,
  `institution_id` int DEFAULT NULL,
  `student_id` int DEFAULT NULL,
  `created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`user_id`),
  UNIQUE KEY `username` (`username`),
  KEY `fk_users_institution` (`institution_id`),
  KEY `fk_users_student` (`student_id`),
  CONSTRAINT `fk_users_institution` FOREIGN KEY (`institution_id`) REFERENCES `institutions` (`institution_id`),
  CONSTRAINT `fk_users_student` FOREIGN KEY (`student_id`) REFERENCES `students` (`student_id`),
  CONSTRAINT `chk_users_role_links` CHECK ((((`role` <> _utf8mb4'registrar') or (`institution_id` is not null)) and ((`role` <> _utf8mb4'student') or (`student_id` is not null))))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

--
-- Temporary view structure for view `v_certificate_status`
--

DROP TABLE IF EXISTS `v_certificate_status`;
/*!50001 DROP VIEW IF EXISTS `v_certificate_status`*/;
SET @saved_cs_client     = @@character_set_client;
/*!50503 SET character_set_client = utf8mb4 */;
/*!50001 CREATE VIEW `v_certificate_status` AS SELECT 
 1 AS `cert_id`,
 1 AS `student_id`,
 1 AS `student_name`,
 1 AS `roll_number`,
 1 AS `institution_id`,
 1 AS `institution_name`,
 1 AS `course_name`,
 1 AS `grade`,
 1 AS `issue_date`,
 1 AS `issued_at`,
 1 AS `revoked`*/;
SET character_set_client = @saved_cs_client;

--
-- Temporary view structure for view `v_institution_stats`
--

DROP TABLE IF EXISTS `v_institution_stats`;
/*!50001 DROP VIEW IF EXISTS `v_institution_stats`*/;
SET @saved_cs_client     = @@character_set_client;
/*!50503 SET character_set_client = utf8mb4 */;
/*!50001 CREATE VIEW `v_institution_stats` AS SELECT 
 1 AS `institution_id`,
 1 AS `institution_name`,
 1 AS `total_certificates`,
 1 AS `revoked_certificates`,
 1 AS `anomalous_certificates`*/;
SET character_set_client = @saved_cs_client;

--
-- Dumping routines for database 'cert_verification'
--

--
-- Final view structure for view `v_certificate_status`
--

/*!50001 DROP VIEW IF EXISTS `v_certificate_status`*/;
/*!50001 SET @saved_cs_client          = @@character_set_client */;
/*!50001 SET @saved_cs_results         = @@character_set_results */;
/*!50001 SET @saved_col_connection     = @@collation_connection */;
/*!50001 SET character_set_client      = utf8mb4 */;
/*!50001 SET character_set_results     = utf8mb4 */;
/*!50001 SET collation_connection      = utf8mb4_0900_ai_ci */;
/*!50001 CREATE ALGORITHM=UNDEFINED */
/*!50013 DEFINER=`root`@`localhost` SQL SECURITY DEFINER */
/*!50001 VIEW `v_certificate_status` AS select `c`.`cert_id` AS `cert_id`,`c`.`student_id` AS `student_id`,`s`.`name` AS `student_name`,`s`.`roll_number` AS `roll_number`,`c`.`institution_id` AS `institution_id`,`i`.`name` AS `institution_name`,`c`.`course_name` AS `course_name`,`c`.`grade` AS `grade`,`c`.`issue_date` AS `issue_date`,`c`.`issued_at` AS `issued_at`,(case when (`r`.`cert_id` is not null) then 'yes' else 'no' end) AS `revoked` from (((`certificates` `c` join `students` `s` on((`s`.`student_id` = `c`.`student_id`))) join `institutions` `i` on((`i`.`institution_id` = `c`.`institution_id`))) left join (select distinct `revocations`.`cert_id` AS `cert_id` from `revocations`) `r` on((`r`.`cert_id` = `c`.`cert_id`))) */;
/*!50001 SET character_set_client      = @saved_cs_client */;
/*!50001 SET character_set_results     = @saved_cs_results */;
/*!50001 SET collation_connection      = @saved_col_connection */;

--
-- Final view structure for view `v_institution_stats`
--

/*!50001 DROP VIEW IF EXISTS `v_institution_stats`*/;
/*!50001 SET @saved_cs_client          = @@character_set_client */;
/*!50001 SET @saved_cs_results         = @@character_set_results */;
/*!50001 SET @saved_col_connection     = @@collation_connection */;
/*!50001 SET character_set_client      = utf8mb4 */;
/*!50001 SET character_set_results     = utf8mb4 */;
/*!50001 SET collation_connection      = utf8mb4_0900_ai_ci */;
/*!50001 CREATE ALGORITHM=UNDEFINED */
/*!50013 DEFINER=`root`@`localhost` SQL SECURITY DEFINER */
/*!50001 VIEW `v_institution_stats` AS select `i`.`institution_id` AS `institution_id`,`i`.`name` AS `institution_name`,count(distinct `c`.`cert_id`) AS `total_certificates`,count(distinct `r`.`cert_id`) AS `revoked_certificates`,count(distinct (case when (`a`.`is_anomaly` = 1) then `c`.`cert_id` end)) AS `anomalous_certificates` from (((`institutions` `i` left join `certificates` `c` on((`c`.`institution_id` = `i`.`institution_id`))) left join `revocations` `r` on((`r`.`cert_id` = `c`.`cert_id`))) left join `anomaly_scores` `a` on((`a`.`cert_id` = `c`.`cert_id`))) group by `i`.`institution_id`,`i`.`name` */;
/*!50001 SET character_set_client      = @saved_cs_client */;
/*!50001 SET character_set_results     = @saved_cs_results */;
/*!50001 SET collation_connection      = @saved_col_connection */;
/*!40103 SET TIME_ZONE=@OLD_TIME_ZONE */;

/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;
/*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;
/*!40014 SET UNIQUE_CHECKS=@OLD_UNIQUE_CHECKS */;
/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;
/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;
/*!40111 SET SQL_NOTES=@OLD_SQL_NOTES */;

-- Dump completed on 2026-12-02 17:04:52
