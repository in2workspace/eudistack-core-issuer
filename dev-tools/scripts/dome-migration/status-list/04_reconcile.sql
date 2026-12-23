-- Paso 5 — Comprobar el resultado contra el staging. No escribe nada.
--
--   psql "$TARGET_DATABASE_URL" -v ON_ERROR_STOP=1 -v schema=<tenant>_issuer -f 04_reconcile.sql
--
-- Las diferencias deben ser 0 y las consultas de duplicados no deben devolver filas.

-- schema es obligatorio: en un mismo entorno conviven varios tenants (p. ej. dome y dome-dev2).
\if :{?schema}
\else
DO $$ BEGIN RAISE EXCEPTION 'Falta -v schema=<tenant>_issuer (por ejemplo, dome_issuer o dome-dev2_issuer)'; END $$;
\endif

\echo '== Recuentos: staging = destino'
SELECT 'status_list' AS table_name,
       (SELECT COUNT(*) FROM migration_status_list.status_list_old) AS staging_count,
       (SELECT COUNT(*) FROM :"schema".status_list)                 AS target_count
UNION ALL
SELECT 'status_list_index',
       (SELECT COUNT(*) FROM migration_status_list.status_list_index_old),
       (SELECT COUNT(*) FROM :"schema".status_list_index);

\echo '== Filas del staging que faltan en destino: 0 y 0'
SELECT 'status_list' AS table_name, COUNT(*) AS missing
  FROM migration_status_list.status_list_old o
  LEFT JOIN :"schema".status_list n ON n.id = o.id
 WHERE n.id IS NULL
UNION ALL
SELECT 'status_list_index', COUNT(*)
  FROM migration_status_list.status_list_index_old o
  LEFT JOIN :"schema".status_list_index n ON n.id = o.id
 WHERE n.id IS NULL;

\echo '== Filas con datos distintos: 0 y 0'
SELECT 'status_list' AS table_name, COUNT(*) AS mismatches
  FROM migration_status_list.status_list_old o
  JOIN :"schema".status_list n ON n.id = o.id
 WHERE n.purpose           IS DISTINCT FROM o.purpose
    OR n.encoded_list      IS DISTINCT FROM o.encoded_list
    OR n.signed_credential IS DISTINCT FROM o.signed_credential
    OR n.created_at        IS DISTINCT FROM o.created_at
    OR n.updated_at        IS DISTINCT FROM o.updated_at
    OR n.format            IS DISTINCT FROM 'bitstring_vc'
UNION ALL
SELECT 'status_list_index', COUNT(*)
  FROM migration_status_list.status_list_index_old o
  JOIN :"schema".status_list_index n ON n.id = o.id
 WHERE n.status_list_id IS DISTINCT FROM o.status_list_id
    OR n.idx            IS DISTINCT FROM o.idx
    OR n.issuance_id    IS DISTINCT FROM o.procedure_id
    OR n.created_at     IS DISTINCT FROM o.created_at;

\echo '== Índices sin lista en destino: 0'
SELECT COUNT(*) AS orphan_indexes
  FROM :"schema".status_list_index sli
  LEFT JOIN :"schema".status_list sl ON sl.id = sli.status_list_id
 WHERE sl.id IS NULL;

\echo '== Índices sin emisión migrada (no se podrán revocar desde EUDIStack): con las emisiones ya migradas, lo esperable es 0'
\echo '   Si no es 0, hipótesis a comprobar: emisiones borradas en el origen que tenían índice (runbook, sección 4.6)'
SELECT COUNT(*) AS indexes_without_issuance
  FROM :"schema".status_list_index sli
  LEFT JOIN :"schema".issuance i ON i.issuance_id = sli.issuance_id
 WHERE i.issuance_id IS NULL;

\echo '== Secuencias: último valor >= id máximo'
SELECT 'status_list' AS table_name,
       (SELECT MAX(id) FROM :"schema".status_list) AS max_id,
       (SELECT last_value FROM pg_sequences
         WHERE format('%I.%I', schemaname, sequencename)
             = pg_get_serial_sequence(format('%I.status_list', :'schema'), 'id')) AS sequence_last_value
UNION ALL
SELECT 'status_list_index',
       (SELECT MAX(id) FROM :"schema".status_list_index),
       (SELECT last_value FROM pg_sequences
         WHERE format('%I.%I', schemaname, sequencename)
             = pg_get_serial_sequence(format('%I.status_list_index', :'schema'), 'id'));

\echo '== Muestra'
SELECT id, purpose, format, created_at, updated_at,
       LEFT(encoded_list, 40)        AS encoded_list_start,
       signed_credential IS NOT NULL AS has_signed_credential
  FROM :"schema".status_list ORDER BY id LIMIT 10;

SELECT id, status_list_id, idx, issuance_id, created_at
  FROM :"schema".status_list_index ORDER BY id LIMIT 10;
