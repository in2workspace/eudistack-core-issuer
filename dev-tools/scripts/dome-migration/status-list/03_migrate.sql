-- Paso 4 — Migrar del staging a las tablas del Issuer, en una sola transacción.
--
--   psql "$TARGET_DATABASE_URL" -v ON_ERROR_STOP=1 -v schema=<tenant>_issuer -f 03_migrate.sql
--
-- Mapeo:
--   issuer.status_list       -> <schema>.status_list        (format = 'bitstring_vc')
--   issuer.status_list_index -> <schema>.status_list_index  (procedure_id -> issuance_id)
--
-- Conserva los id (forman parte de la URL de la lista) y después ajusta las secuencias.
-- Si el destino no está vacío, falla sin escribir nada.

-- schema es obligatorio: en un mismo entorno conviven varios tenants (p. ej. dome y dome-dev2).
\if :{?schema}
\else
DO $$ BEGIN RAISE EXCEPTION 'Falta -v schema=<tenant>_issuer (por ejemplo, dome_issuer o dome-dev2_issuer)'; END $$;
\endif

BEGIN;

LOCK TABLE :"schema".status_list, :"schema".status_list_index IN SHARE ROW EXCLUSIVE MODE;

SELECT EXISTS (SELECT 1 FROM :"schema".status_list)
    OR EXISTS (SELECT 1 FROM :"schema".status_list_index) AS target_not_empty \gset
\if :target_not_empty
DO $$ BEGIN RAISE EXCEPTION 'Target status list tables are not empty: migration aborted'; END $$;
\endif

INSERT INTO :"schema".status_list (id, purpose, format, encoded_list, signed_credential, created_at, updated_at)
SELECT id, purpose, 'bitstring_vc', encoded_list, signed_credential, created_at, updated_at
  FROM migration_status_list.status_list_old
 ORDER BY id;

INSERT INTO :"schema".status_list_index (id, status_list_id, idx, issuance_id, created_at)
SELECT id, status_list_id, idx, procedure_id, created_at
  FROM migration_status_list.status_list_index_old
 ORDER BY id;

SELECT setval(pg_get_serial_sequence(format('%I.status_list', :'schema'), 'id'),
              COALESCE((SELECT MAX(id) FROM :"schema".status_list), 1), true);

SELECT setval(pg_get_serial_sequence(format('%I.status_list_index', :'schema'), 'id'),
              COALESCE((SELECT MAX(id) FROM :"schema".status_list_index), 1), true);

COMMIT;
