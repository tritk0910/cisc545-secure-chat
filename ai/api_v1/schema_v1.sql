-- Cloud API v1 (AI version) schema.
-- New tables beside the v0 tables (users, tokens) in clouddb; v0 tables are not touched.
-- All timestamps are stored in UTC (the PHP code always writes UTC_TIMESTAMP()).
--
-- Apply with:  mysql -u cloud -p clouddb < schema_v1.sql

CREATE TABLE IF NOT EXISTS users_aiv1 (
  id          INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  username    VARCHAR(32)  NOT NULL,
  pw_hash     VARCHAR(255) NOT NULL,           -- password_hash() output (bcrypt, cost 12)
  created_at  DATETIME     NOT NULL,
  UNIQUE KEY uq_users_aiv1_username (username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;

-- Only the SHA-256 (hex) of each bearer token is stored, never the token itself.
CREATE TABLE IF NOT EXISTS tokens_aiv1 (
  token_hash  CHAR(64)     NOT NULL PRIMARY KEY,
  user_id     INT UNSIGNED NOT NULL,
  created_at  DATETIME     NOT NULL,
  expires_at  DATETIME     NOT NULL,
  KEY idx_tokens_aiv1_user (user_id),
  KEY idx_tokens_aiv1_expires (expires_at),
  CONSTRAINT fk_tokens_aiv1_user FOREIGN KEY (user_id) REFERENCES users_aiv1 (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=ascii COLLATE=ascii_bin;

-- One row per login attempt that reached the password check.
-- username is the string as submitted (truncated to 64 chars), even if no such user exists,
-- so non-existent usernames are locked exactly like real ones.
CREATE TABLE IF NOT EXISTS login_attempts_aiv1 (
  id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  username    VARCHAR(64)  NOT NULL,
  ip          VARCHAR(45)  NOT NULL,
  success     TINYINT(1)   NOT NULL,
  at          DATETIME(6)  NOT NULL,
  KEY idx_attempts_aiv1_user (username, success, at),
  KEY idx_attempts_aiv1_ip (ip, success, at),
  KEY idx_attempts_aiv1_at (at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin;
