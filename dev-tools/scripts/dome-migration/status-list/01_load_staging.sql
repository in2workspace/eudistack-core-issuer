-- Paso 2 — Crear el staging en la BD destino y cargar los CSV.
--
-- Ejecutar contra la BD destino desde la carpeta donde están los CSV:
--   psql "$TARGET_DATABASE_URL" -v ON_ERROR_STOP=1 -f 01_load_staging.sql
--
-- Re-ejecutable: borra y vuelve a crear las tablas de staging.

BEGIN;

CREATE SCHEMA IF NOT EXISTS migration_status_list;

DROP TABLE IF EXISTS migration_status_list.status_list_index_old;
DROP TABLE IF EXISTS migration_status_list.status_list_old;

CREATE TABLE migration_status_list.status_list_old (
    id                BIGINT PRIMARY KEY,
    purpose           TEXT   NOT NULL,
    encoded_list      TEXT   NOT NULL,
    signed_credential TEXT,
    created_at        TIMESTAMPTZ,
    updated_at        TIMESTAMPTZ
);

CREATE TABLE migration_status_list.status_list_index_old (
    id             BIGINT  PRIMARY KEY,
    status_list_id BIGINT  NOT NULL,
    idx            INTEGER NOT NULL,
    procedure_id   UUID    NOT NULL,
    created_at     TIMESTAMPTZ
);

\copy migration_status_list.status_list_old (id, purpose, encoded_list, signed_credential, created_at, updated_at) FROM 'status_list.csv' WITH CSV HEADER

\copy migration_status_list.status_list_index_old (id, status_list_id, idx, procedure_id, created_at) FROM 'status_list_index.csv' WITH CSV HEADER

COMMIT;

-- Recuentos del staging: deben coincidir con los del origen (paso 1).
SELECT 'status_list_old' AS table_name, COUNT(*) AS count FROM migration_status_list.status_list_old
UNION ALL
SELECT 'status_list_index_old', COUNT(*) FROM migration_status_list.status_list_index_old;
