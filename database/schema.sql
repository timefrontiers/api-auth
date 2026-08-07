-- ============================================
-- TimeFrontiers API Auth Database Schema
-- Version: 1.0.0
-- ============================================

-- Developers table (users who own apps)
-- PREFIX: 341 | ALPHA_CODE: DEV
CREATE TABLE IF NOT EXISTS `developers` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `code` VARCHAR(15) CHARACTER SET ascii COLLATE ascii_bin NOT NULL COMMENT 'Public identifier: 341 + 8-12 random digits',
  `status` ENUM('pending', 'active', 'suspended', 'banned') NOT NULL DEFAULT 'pending',
  `email` VARCHAR(255) NOT NULL,
  `name` CHAR(64) NOT NULL,
  `surname` CHAR(64) NOT NULL,
  `_is_system` TINYINT(1) NOT NULL DEFAULT 0,
  `_created` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `_updated` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_developers_code` (`code`),
  UNIQUE KEY `uk_developers_email` (`email`),
  KEY `idx_developers_status` (`status`),
  CONSTRAINT `chk_developers_public_code` CHECK (`code` REGEXP '^341[0-9]{8,12}$')
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Applications table
CREATE TABLE IF NOT EXISTS `apps` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `developer_id` BIGINT UNSIGNED NOT NULL,
  `name` VARCHAR(128) NOT NULL,
  `title` VARCHAR(255) NOT NULL,
  `description` TEXT,
  `domain` VARCHAR(255) DEFAULT NULL,
  `webhook_url` VARCHAR(500) DEFAULT NULL,
  `public_key` VARCHAR(64) NOT NULL,
  `secret_key` VARCHAR(128) NOT NULL,
  `status` ENUM('pending', 'active', 'suspended', 'revoked') NOT NULL DEFAULT 'pending',
  `rate_limit` INT UNSIGNED NOT NULL DEFAULT 1000 COMMENT 'Requests per hour',
  `request_ttl` INT UNSIGNED NOT NULL DEFAULT 30 COMMENT 'Request validity in seconds',
  `allowed_ips` JSON DEFAULT NULL COMMENT 'IP whitelist, null = all allowed',
  `metadata` JSON DEFAULT NULL,
  `_created` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `_updated` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_apps_name` (`name`),
  UNIQUE KEY `uk_apps_public_key` (`public_key`),
  KEY `idx_apps_developer` (`developer_id`),
  KEY `idx_apps_status` (`status`),
  CONSTRAINT `fk_apps_developer` FOREIGN KEY (`developer_id`)
    REFERENCES `developers` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Nonce store for replay protection
CREATE TABLE IF NOT EXISTS `auth_nonces` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `nonce_hash` CHAR(64) NOT NULL COMMENT 'SHA-256 of nonce',
  `app_id` BIGINT UNSIGNED NOT NULL,
  `expires_at` DATETIME NOT NULL,
  `_created` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_nonces_hash` (`nonce_hash`),
  KEY `idx_nonces_expires` (`expires_at`),
  KEY `idx_nonces_app` (`app_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- Request log for auditing
CREATE TABLE IF NOT EXISTS `request_logs` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `app_id` BIGINT UNSIGNED NOT NULL,
  `method` VARCHAR(10) NOT NULL,
  `path` VARCHAR(500) NOT NULL,
  `ip_address` VARCHAR(45) DEFAULT NULL,
  `user_agent` VARCHAR(500) DEFAULT NULL,
  `response_code` SMALLINT UNSIGNED DEFAULT NULL,
  `execution_ms` INT UNSIGNED DEFAULT NULL,
  `_created` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_logs_app` (`app_id`),
  KEY `idx_logs_created` (`_created`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================
-- Cleanup Events (run periodically)
-- ============================================

-- Enable event scheduler if not already enabled
-- SET GLOBAL event_scheduler = ON;

-- Auto-cleanup expired nonces
DELIMITER //
CREATE EVENT IF NOT EXISTS `cleanup_expired_nonces`
ON SCHEDULE EVERY 5 MINUTE
DO
BEGIN
  DELETE FROM `auth_nonces` WHERE `expires_at` < NOW();
END//
DELIMITER ;

-- Auto-cleanup old request logs (keep 30 days)
DELIMITER //
CREATE EVENT IF NOT EXISTS `cleanup_old_request_logs`
ON SCHEDULE EVERY 1 DAY
STARTS CURRENT_DATE + INTERVAL 1 DAY + INTERVAL 3 HOUR
DO
BEGIN
  DELETE FROM `request_logs` WHERE `_created` < DATE_SUB(NOW(), INTERVAL 30 DAY);
END//
DELIMITER ;
