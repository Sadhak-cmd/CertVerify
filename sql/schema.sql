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
  PRIMARY KEY (`cert_id`),
  KEY `student_id` (`student_id`),
  KEY `institution_id` (`institution_id`),
  CONSTRAINT `certificates_ibfk_1` FOREIGN KEY (`student_id`) REFERENCES `students` (`student_id`),
  CONSTRAINT `certificates_ibfk_2` FOREIGN KEY (`institution_id`) REFERENCES `institutions` (`institution_id`)
) ENGINE=InnoDB AUTO_INCREMENT=530 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
/*!40101 SET character_set_client = @saved_cs_client */;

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
) ENGINE=InnoDB AUTO_INCREMENT=525 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci;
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
-- Dumping routines for database 'cert_verification'
--
/*!40103 SET TIME_ZONE=@OLD_TIME_ZONE */;

/*!40101 SET SQL_MODE=@OLD_SQL_MODE */;
/*!40014 SET FOREIGN_KEY_CHECKS=@OLD_FOREIGN_KEY_CHECKS */;
/*!40014 SET UNIQUE_CHECKS=@OLD_UNIQUE_CHECKS */;
/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;
/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;
/*!40111 SET SQL_NOTES=@OLD_SQL_NOTES */;

-- Dump completed on 2026-12-02 16:53:09
