-- File service v1 (AI version) metadata table, PostgreSQL database filedb.
-- Lives beside the v0 table `files`, which is not touched.
-- Run as a superuser:  sudo -u postgres psql -d filedb -f schema_v1.sql
-- (If filesvc creates the table itself, the GRANT lines are not needed.)

CREATE TABLE IF NOT EXISTS files_aiv1 (
    id          BIGSERIAL    PRIMARY KEY,
    owner       VARCHAR(64)  NOT NULL,              -- username from /whoami, never from the request
    filename    VARCHAR(255) NOT NULL,              -- client's label only, never used as a path
    size        BIGINT       NOT NULL CHECK (size >= 0),
    blob_id     UUID         NOT NULL UNIQUE,       -- file on disk: ~/storage_aiv1/<blob_id>.bin
    uploaded_at TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    CONSTRAINT files_aiv1_owner_filename_key UNIQUE (owner, filename)
);

-- The UNIQUE (owner, filename) index also serves LIST (WHERE owner = ...).

GRANT SELECT, INSERT, UPDATE ON files_aiv1 TO filesvc;
GRANT USAGE, SELECT ON SEQUENCE files_aiv1_id_seq TO filesvc;
