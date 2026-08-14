-- PostgreSQL hardening statements
-- Run via: sudo -u postgres psql < postgres-database.sql

-- Tighten the default public schema (world-writable by default on Debian/Ubuntu)
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON DATABASE postgres FROM PUBLIC;

-- Force a strong password on the postgres superuser:
--   ALTER ROLE postgres PASSWORD '<strong-password>';

-- Require SCRAM password hashing
ALTER SYSTEM SET password_encryption = 'scram-sha-256';
SELECT pg_reload_conf();
