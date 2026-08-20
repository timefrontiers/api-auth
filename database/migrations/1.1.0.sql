-- API Auth 1.0.x -> 1.1.0. MySQL 8.0.29+ and MariaDB 10.6+.
-- Run the preflight queries in UPGRADING.md and take a backup first.

DROP PROCEDURE IF EXISTS `api_auth_add_column_v110`;
DROP PROCEDURE IF EXISTS `api_auth_drop_column_v110`;
DROP PROCEDURE IF EXISTS `api_auth_add_index_v110`;
DROP PROCEDURE IF EXISTS `api_auth_drop_index_v110`;
DROP PROCEDURE IF EXISTS `api_auth_add_fk_v110`;
DROP PROCEDURE IF EXISTS `api_auth_migrate_logs_v110`;

DELIMITER //
CREATE PROCEDURE `api_auth_add_column_v110`(IN p_table VARCHAR(64), IN p_column VARCHAR(64), IN p_definition TEXT)
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = DATABASE() AND table_name = p_table AND column_name = p_column
  ) THEN
    SET @ddl = CONCAT('ALTER TABLE `', p_table, '` ADD COLUMN `', p_column, '` ', p_definition);
    PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
  END IF;
END//
CREATE PROCEDURE `api_auth_drop_column_v110`(IN p_table VARCHAR(64), IN p_column VARCHAR(64))
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = DATABASE() AND table_name = p_table AND column_name = p_column
  ) THEN
    SET @ddl = CONCAT('ALTER TABLE `', p_table, '` DROP COLUMN `', p_column, '`');
    PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
  END IF;
END//
CREATE PROCEDURE `api_auth_add_index_v110`(IN p_table VARCHAR(64), IN p_index VARCHAR(64), IN p_definition TEXT)
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM information_schema.statistics
    WHERE table_schema = DATABASE() AND table_name = p_table AND index_name = p_index
  ) THEN
    SET @ddl = CONCAT('ALTER TABLE `', p_table, '` ADD ', p_definition);
    PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
  END IF;
END//
CREATE PROCEDURE `api_auth_drop_index_v110`(IN p_table VARCHAR(64), IN p_index VARCHAR(64))
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.statistics
    WHERE table_schema = DATABASE() AND table_name = p_table AND index_name = p_index
  ) THEN
    SET @ddl = CONCAT('ALTER TABLE `', p_table, '` DROP INDEX `', p_index, '`');
    PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
  END IF;
END//
CREATE PROCEDURE `api_auth_add_fk_v110`(IN p_table VARCHAR(64), IN p_name VARCHAR(64), IN p_definition TEXT)
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM information_schema.table_constraints
    WHERE constraint_schema = DATABASE() AND table_name = p_table
      AND constraint_name = p_name AND constraint_type = 'FOREIGN KEY'
  ) THEN
    SET @ddl = CONCAT('ALTER TABLE `', p_table, '` ADD CONSTRAINT `', p_name, '` ', p_definition);
    PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
  END IF;
END//
CREATE PROCEDURE `api_auth_migrate_logs_v110`()
BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = DATABASE() AND table_name = 'request_logs' AND column_name = 'path'
  ) THEN
    SET @ddl = 'UPDATE `request_logs` SET `route` = ''/[REDACTED]'', `query_keys` = NULL, `reason_code` = COALESCE(`reason_code`, CASE WHEN `response_code` < 400 THEN ''AUTHENTICATED'' ELSE ''LEGACY_AUTH_ERROR'' END) WHERE `route` IS NULL OR `reason_code` IS NULL';
    PREPARE stmt FROM @ddl; EXECUTE stmt; DEALLOCATE PREPARE stmt;
  ELSE
    UPDATE `request_logs`
    SET `route` = '/[REDACTED]',
        `query_keys` = NULL,
        `reason_code` = COALESCE(`reason_code`, CASE WHEN `response_code` < 400 THEN 'AUTHENTICATED' ELSE 'LEGACY_AUTH_ERROR' END);
  END IF;
END//
DELIMITER ;

CALL `api_auth_add_column_v110`('apps', 'current_key_id', 'VARCHAR(64) DEFAULT NULL AFTER `secret_key`');
CALL `api_auth_add_column_v110`('apps', 'current_secret_ciphertext', 'TEXT DEFAULT NULL AFTER `current_key_id`');
CALL `api_auth_add_column_v110`('apps', 'current_secret_nonce', 'VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin DEFAULT NULL AFTER `current_secret_ciphertext`');
CALL `api_auth_add_column_v110`('apps', 'previous_key_id', 'VARCHAR(64) DEFAULT NULL AFTER `current_secret_nonce`');
CALL `api_auth_add_column_v110`('apps', 'previous_secret_ciphertext', 'TEXT DEFAULT NULL AFTER `previous_key_id`');
CALL `api_auth_add_column_v110`('apps', 'previous_secret_nonce', 'VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin DEFAULT NULL AFTER `previous_secret_ciphertext`');
CALL `api_auth_add_column_v110`('apps', 'previous_legacy_secret', 'VARCHAR(128) DEFAULT NULL AFTER `previous_secret_nonce`');
CALL `api_auth_add_column_v110`('apps', 'previous_valid_until', 'DATETIME DEFAULT NULL AFTER `previous_legacy_secret`');
CALL `api_auth_add_column_v110`('apps', 'secret_version', 'INT UNSIGNED NOT NULL DEFAULT 1 AFTER `previous_valid_until`');
CALL `api_auth_add_column_v110`('apps', 'secret_rotated_at', 'DATETIME DEFAULT NULL AFTER `secret_version`');
ALTER TABLE `apps`
  MODIFY COLUMN `public_key` VARCHAR(128) NOT NULL,
  MODIFY COLUMN `secret_key` VARCHAR(128) DEFAULT NULL;

CALL `api_auth_drop_index_v110`('auth_nonces', 'uk_nonces_hash');
CALL `api_auth_add_index_v110`('auth_nonces', 'uk_nonces_app_hash', 'UNIQUE KEY `uk_nonces_app_hash` (`app_id`, `nonce_hash`)');
CALL `api_auth_add_fk_v110`('auth_nonces', 'fk_auth_nonces_app', 'FOREIGN KEY (`app_id`) REFERENCES `apps` (`id`) ON DELETE CASCADE');

CREATE TABLE IF NOT EXISTS `auth_rate_limits` (
  `app_id` BIGINT UNSIGNED NOT NULL,
  `window_start` DATETIME NOT NULL,
  `request_count` BIGINT UNSIGNED NOT NULL DEFAULT 0,
  PRIMARY KEY (`app_id`, `window_start`),
  KEY `idx_rate_limits_window` (`window_start`),
  CONSTRAINT `fk_auth_rate_limits_app` FOREIGN KEY (`app_id`) REFERENCES `apps` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CALL `api_auth_add_column_v110`('request_logs', 'route', 'VARCHAR(500) DEFAULT NULL AFTER `method`');
CALL `api_auth_add_column_v110`('request_logs', 'query_keys', 'JSON DEFAULT NULL AFTER `route`');
CALL `api_auth_add_column_v110`('request_logs', 'reason_code', 'VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin DEFAULT NULL AFTER `user_agent`');
CALL `api_auth_migrate_logs_v110`();
ALTER TABLE `request_logs`
  MODIFY COLUMN `app_id` BIGINT UNSIGNED DEFAULT NULL,
  MODIFY COLUMN `method` VARCHAR(16) NOT NULL,
  MODIFY COLUMN `route` VARCHAR(500) NOT NULL,
  MODIFY COLUMN `reason_code` VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL;
CALL `api_auth_drop_column_v110`('request_logs', 'path');
CALL `api_auth_add_index_v110`('request_logs', 'idx_logs_app_created', 'KEY `idx_logs_app_created` (`app_id`, `_created`)');
CALL `api_auth_add_index_v110`('request_logs', 'idx_logs_reason_created', 'KEY `idx_logs_reason_created` (`reason_code`, `_created`)');
CALL `api_auth_add_fk_v110`('request_logs', 'fk_request_logs_app', 'FOREIGN KEY (`app_id`) REFERENCES `apps` (`id`) ON DELETE SET NULL');

DROP PROCEDURE `api_auth_add_column_v110`;
DROP PROCEDURE `api_auth_drop_column_v110`;
DROP PROCEDURE `api_auth_add_index_v110`;
DROP PROCEDURE `api_auth_drop_index_v110`;
DROP PROCEDURE `api_auth_add_fk_v110`;
DROP PROCEDURE `api_auth_migrate_logs_v110`;
