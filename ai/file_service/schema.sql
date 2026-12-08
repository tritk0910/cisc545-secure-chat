-- File service v0 metadata table (PostgreSQL, database filedb).
-- Run as a superuser, e.g.:  sudo -u postgres psql -d filedb -f schema.sql
-- Skip the GRANT lines if the table is created by filesvc itself.

CREATE TABLE IF NOT EXISTS files (
    id          SERIAL PRIMARY KEY,
    owner       VARCHAR(64)  NOT NULL,
    filename    TEXT         NOT NULL,
    size        BIGINT       NOT NULL,
    stored_path TEXT         NOT NULL,
    uploaded_at TIMESTAMP    NOT NULL DEFAULT NOW()
);

GRANT SELECT, INSERT ON files TO filesvc;
GRANT USAGE, SELECT ON SEQUENCE files_id_seq TO filesvc;
