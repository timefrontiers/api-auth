-- TimeFrontiers API Auth fresh-install schema, version 1.1.0.
-- Scheduled cleanup is intentionally host-managed; see UPGRADING.md.

CREATE TABLE IF NOT EXISTS `developers` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `code` VARCHAR(15) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  `status` ENUM('pending', 'active', 'suspended', 'banned') NOT NULL DEFAULT 'pending',
  `email` VARCHAR(255) NOT NULL,
  `name` VARCHAR(64) NOT NULL,
  `surname` VARCHAR(64) NOT NULL,
  `_is_system` TINYINT(1) NOT NULL DEFAULT 0,
  `_created` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `_updated` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_developers_code` (`code`),
  UNIQUE KEY `uk_developers_email` (`email`),
  KEY `idx_developers_status` (`status`),
  CONSTRAINT `chk_developers_public_code` CHECK (`code` REGEXP '^341[0-9]{8,12}$')
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `apps` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `developer_id` BIGINT UNSIGNED NOT NULL,
  `name` VARCHAR(128) NOT NULL,
  `title` VARCHAR(255) NOT NULL,
  `description` TEXT DEFAULT NULL,
  `domain` VARCHAR(255) DEFAULT NULL,
  `webhook_url` VARCHAR(500) DEFAULT NULL,
  `public_key` VARCHAR(128) NOT NULL,
  `secret_key` VARCHAR(128) DEFAULT NULL COMMENT 'Legacy 1.0 transition only; clear after encrypted rotation',
  `current_key_id` VARCHAR(64) DEFAULT NULL,
  `current_secret_ciphertext` TEXT DEFAULT NULL,
  `current_secret_nonce` VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin DEFAULT NULL,
  `previous_key_id` VARCHAR(64) DEFAULT NULL,
  `previous_secret_ciphertext` TEXT DEFAULT NULL,
  `previous_secret_nonce` VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin DEFAULT NULL,
  `previous_legacy_secret` VARCHAR(128) DEFAULT NULL,
  `previous_valid_until` DATETIME DEFAULT NULL,
  `secret_version` INT UNSIGNED NOT NULL DEFAULT 1,
  `secret_rotated_at` DATETIME DEFAULT NULL,
  `status` ENUM('pending', 'active', 'suspended', 'revoked') NOT NULL DEFAULT 'pending',
  `rate_limit` INT UNSIGNED NOT NULL DEFAULT 1000,
  `request_ttl` INT UNSIGNED NOT NULL DEFAULT 30,
  `allowed_ips` JSON DEFAULT NULL,
  `metadata` JSON DEFAULT NULL,
  `_created` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  `_updated` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_apps_name` (`name`),
  UNIQUE KEY `uk_apps_public_key` (`public_key`),
  KEY `idx_apps_developer` (`developer_id`),
  KEY `idx_apps_status` (`status`),
  CONSTRAINT `fk_apps_developer` FOREIGN KEY (`developer_id`) REFERENCES `developers` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `auth_nonces` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `nonce_hash` CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  `app_id` BIGINT UNSIGNED NOT NULL,
  `expires_at` DATETIME NOT NULL,
  `_created` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uk_nonces_app_hash` (`app_id`, `nonce_hash`),
  KEY `idx_nonces_expires` (`expires_at`),
  CONSTRAINT `fk_auth_nonces_app` FOREIGN KEY (`app_id`) REFERENCES `apps` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `auth_rate_limits` (
  `app_id` BIGINT UNSIGNED NOT NULL,
  `window_start` DATETIME NOT NULL,
  `request_count` BIGINT UNSIGNED NOT NULL DEFAULT 0,
  PRIMARY KEY (`app_id`, `window_start`),
  KEY `idx_rate_limits_window` (`window_start`),
  CONSTRAINT `fk_auth_rate_limits_app` FOREIGN KEY (`app_id`) REFERENCES `apps` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `request_logs` (
  `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  `app_id` BIGINT UNSIGNED DEFAULT NULL,
  `method` VARCHAR(16) NOT NULL,
  `route` VARCHAR(500) NOT NULL,
  `query_keys` JSON DEFAULT NULL,
  `ip_address` VARCHAR(45) DEFAULT NULL,
  `user_agent` VARCHAR(500) DEFAULT NULL,
  `reason_code` VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  `response_code` SMALLINT UNSIGNED DEFAULT NULL,
  `execution_ms` INT UNSIGNED DEFAULT NULL,
  `_created` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  KEY `idx_logs_app_created` (`app_id`, `_created`),
  KEY `idx_logs_created` (`_created`),
  KEY `idx_logs_reason_created` (`reason_code`, `_created`),
  CONSTRAINT `fk_request_logs_app` FOREIGN KEY (`app_id`) REFERENCES `apps` (`id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
