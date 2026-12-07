-- OptiServe Mission Orders (ODM) - MySQL / MariaDB Schema for InfinityFree phpMyAdmin
-- Select your database in phpMyAdmin first, then Import this file -> Go

CREATE TABLE IF NOT EXISTS `employees` (
  `id` VARCHAR(36) NOT NULL,
  `first_name` VARCHAR(255) NOT NULL,
  `last_name` VARCHAR(255) NOT NULL,
  `position` VARCHAR(255) NOT NULL,
  `entry_date` VARCHAR(10) NULL,
  `conge_days` DECIMAL(8,1) NOT NULL DEFAULT 0.0,
  `recuperation_days` DECIMAL(8,1) NOT NULL DEFAULT 0.0,
  `active_leave` LONGTEXT NULL,
  `leave_history` LONGTEXT NOT NULL,
  `departure` LONGTEXT NULL,
  `created_at` VARCHAR(64) NOT NULL,
  PRIMARY KEY (`id`),
  INDEX `idx_employees_last_name` (`last_name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `vehicles` (
  `id` VARCHAR(36) NOT NULL,
  `model` VARCHAR(255) NOT NULL,
  `registration_plate` VARCHAR(100) NOT NULL,
  `created_at` VARCHAR(64) NOT NULL,
  PRIMARY KEY (`id`),
  INDEX `idx_vehicles_model` (`model`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `projects` (
  `id` VARCHAR(36) NOT NULL,
  `name` VARCHAR(255) NOT NULL,
  `description` TEXT NULL,
  `created_at` VARCHAR(64) NOT NULL,
  PRIMARY KEY (`id`),
  INDEX `idx_projects_name` (`name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `mission_orders` (
  `id` VARCHAR(36) NOT NULL,
  `order_number` VARCHAR(50) NOT NULL,
  `employee_id` VARCHAR(36) NOT NULL,
  `vehicle_id` VARCHAR(36) NULL,
  `transport_type` ENUM('vehicle', 'plane', 'any_transport', 'other') NOT NULL DEFAULT 'vehicle',
  `transport_custom` VARCHAR(160) NULL,
  `project_id` VARCHAR(36) NULL,
  `destination` VARCHAR(255) NOT NULL,
  `start_date` VARCHAR(10) NOT NULL,
  `end_date` VARCHAR(10) NOT NULL,
  `status` ENUM('draft', 'issued', 'archived') NOT NULL DEFAULT 'issued',
  `authorized_by` ENUM('operations', 'administration') NULL DEFAULT NULL,
  `self_drive` TINYINT(1) NOT NULL DEFAULT 1,
  `notes` TEXT NULL,
  `created_at` VARCHAR(64) NOT NULL,
  PRIMARY KEY (`id`),
  UNIQUE KEY `uniq_mission_orders_order_number` (`order_number`),
  INDEX `idx_mission_orders_employee` (`employee_id`),
  INDEX `idx_mission_orders_vehicle` (`vehicle_id`),
  INDEX `idx_mission_orders_project` (`project_id`),
  INDEX `idx_mission_orders_start_date` (`start_date`),
  INDEX `idx_mission_orders_created_at` (`created_at`),
  CONSTRAINT `fk_mission_orders_employee`
    FOREIGN KEY (`employee_id`) REFERENCES `employees` (`id`)
    ON DELETE RESTRICT ON UPDATE CASCADE,
  CONSTRAINT `fk_mission_orders_vehicle`
    FOREIGN KEY (`vehicle_id`) REFERENCES `vehicles` (`id`)
    ON DELETE RESTRICT ON UPDATE CASCADE,
  CONSTRAINT `fk_mission_orders_project`
    FOREIGN KEY (`project_id`) REFERENCES `projects` (`id`)
    ON DELETE SET NULL ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `order_sequences` (
  `year_key` VARCHAR(10) NOT NULL,
  `last_seq` INT NOT NULL DEFAULT 0,
  PRIMARY KEY (`year_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `app_settings` (
  `id` TINYINT UNSIGNED NOT NULL,
  `admin_password_hash` VARCHAR(255) NULL,
  `admin_password_set_at` VARCHAR(64) NULL,
  `viewer_username` VARCHAR(64) NULL,
  `viewer_password_hash` VARCHAR(255) NULL,
  `viewer_password_set_at` VARCHAR(64) NULL,
  `viewer_token_version` INT UNSIGNED NOT NULL DEFAULT 1,
  `session_secret` VARCHAR(128) NULL,
  `token_version` INT UNSIGNED NOT NULL DEFAULT 1,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `revoked_tokens` (
  `jti` VARCHAR(64) NOT NULL,
  `expires_at` BIGINT UNSIGNED NOT NULL,
  PRIMARY KEY (`jti`),
  INDEX `idx_revoked_tokens_expires` (`expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `login_attempts` (
  `ip_hash` CHAR(64) NOT NULL,
  `attempts` INT UNSIGNED NOT NULL DEFAULT 0,
  `first_attempt_at` BIGINT UNSIGNED NOT NULL,
  `blocked_until` BIGINT UNSIGNED NOT NULL DEFAULT 0,
  PRIMARY KEY (`ip_hash`),
  INDEX `idx_login_attempts_blocked` (`blocked_until`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT IGNORE INTO `app_settings` (`id`, `admin_password_hash`, `admin_password_set_at`, `viewer_username`, `viewer_password_hash`, `viewer_password_set_at`, `viewer_token_version`, `session_secret`, `token_version`)
VALUES (1, NULL, NULL, NULL, NULL, NULL, 1, NULL, 1);

CREATE TABLE IF NOT EXISTS `app_signatures` (
  `direction_key` VARCHAR(32) NOT NULL,
  `image_data` LONGTEXT NULL,
  `updated_at` VARCHAR(64) NOT NULL,
  PRIMARY KEY (`direction_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS `audit_logs` (
  `id` VARCHAR(36) NOT NULL,
  `action` VARCHAR(32) NOT NULL,
  `entity` VARCHAR(32) NOT NULL,
  `entity_id` VARCHAR(64) NULL,
  `target_label` VARCHAR(255) NOT NULL,
  `details` TEXT NULL,
  `actor` VARCHAR(64) NOT NULL DEFAULT 'admin',
  `created_at` VARCHAR(64) NOT NULL,
  PRIMARY KEY (`id`),
  INDEX `idx_audit_logs_created_at` (`created_at`),
  INDEX `idx_audit_logs_entity` (`entity`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `app_header` (
  `id` TINYINT UNSIGNED NOT NULL,
  `enabled` TINYINT(1) NOT NULL DEFAULT 0,
  `image_data` LONGTEXT NULL,
  `footer_image_data` LONGTEXT NULL,
  `source_name` VARCHAR(120) NULL,
  `footer_source_name` VARCHAR(120) NULL,
  `updated_at` VARCHAR(64) NULL,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

INSERT IGNORE INTO `app_header` (`id`, `enabled`, `image_data`, `footer_image_data`, `source_name`, `footer_source_name`, `updated_at`)
VALUES (1, 0, NULL, NULL, NULL, NULL, NULL);

CREATE TABLE IF NOT EXISTS `employee_contracts` (
  `id` VARCHAR(36) NOT NULL,
  `employee_id` VARCHAR(36) NOT NULL,
  `contract_type` VARCHAR(64) NOT NULL DEFAULT 'CDD',
  `start_date` VARCHAR(10) NOT NULL,
  `end_date` VARCHAR(10) NULL,
  `notes` TEXT NULL,
  `created_at` VARCHAR(64) NOT NULL,
  PRIMARY KEY (`id`),
  INDEX `idx_employee_contracts_employee` (`employee_id`),
  INDEX `idx_employee_contracts_end_date` (`end_date`),
  CONSTRAINT `fk_employee_contracts_employee`
    FOREIGN KEY (`employee_id`) REFERENCES `employees` (`id`)
    ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

