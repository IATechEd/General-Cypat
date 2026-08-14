-- MySQL / MariaDB hardening statements
-- Run via: mysql -u root < mysql-database.sql  (after mysql_secure_installation)

-- Remove anonymous users
DELETE FROM mysql.user WHERE user = '';

-- Remove the default test database
DROP DATABASE IF EXISTS test;
DELETE FROM mysql.db WHERE db = 'test';

-- Enforce a strong password policy (MariaDB / MySQL 5.7).
-- On MySQL 8.0+ use the validate_password COMPONENT instead of these globals.
SET GLOBAL validate_password_policy = STRONG;
SET GLOBAL validate_password_length = 12;
SET GLOBAL default_password_lifetime = 90;

-- Apply changes
FLUSH PRIVILEGES;
