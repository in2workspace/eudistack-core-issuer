-- Paso 3 — Validaciones previas, sobre el staging y el destino. No escribe nada.
--
--   psql "$TARGET_DATABASE_URL" -v ON_ERROR_STOP=1 -v schema=<tenant>_issuer -f 02_validate.sql
--
-- schema: esquema del Issuer del tenant destino (obligatorio).
-- Salvo la primera, todas las consultas deben devolver 0 o ninguna fila.

-- schema es obligatorio: en un mismo entorno conviven varios tenants (p. ej. dome y dome-dev2).
\if :{?schema}
\else
DO $$ BEGIN RAISE EXCEPTION 'Falta -v schema=<tenant>_issuer (por ejemplo, dome_issuer o dome-dev2_issuer)'; END $$;
\endif

\echo '== Tablas destino: deben existir las dos'
SELECT to_regclass(format('%I.status_list', :'schema'))       AS status_list,
       to_regclass(format('%I.status_list_index', :'schema')) AS status_list_index;

\echo '== Destino vacío (la migración conserva los id): 0 y 0'
SELECT 'status_list' AS table_name, COUNT(*) AS count FROM :"schema".status_list
UNION ALL
SELECT 'status_list_index', COUNT(*) FROM :"schema".status_list_index;

\echo '== Índices sin lista en el staging: 0'
SELECT COUNT(*) AS orphan_indexes
  FROM migration_status_list.status_list_index_old sli
  LEFT JOIN migration_status_list.status_list_old sl ON sl.id = sli.status_list_id
 WHERE sl.id IS NULL;

\echo '== (status_list_id, idx) repetidos, UNIQUE en destino: ninguna fila'
SELECT status_list_id, idx, COUNT(*) AS count
  FROM migration_status_list.status_list_index_old
 GROUP BY status_list_id, idx
HAVING COUNT(*) > 1;

\echo '== procedure_id repetidos (pasa a issuance_id, UNIQUE en destino): ninguna fila'
SELECT procedure_id, COUNT(*) AS count
  FROM migration_status_list.status_list_index_old
 GROUP BY procedure_id
HAVING COUNT(*) > 1;

\echo '== Fechas vacías (NOT NULL en destino): 0 y 0'
SELECT 'status_list_old' AS table_name, COUNT(*) AS null_dates
  FROM migration_status_list.status_list_old
 WHERE created_at IS NULL OR updated_at IS NULL
UNION ALL
SELECT 'status_list_index_old', COUNT(*)
  FROM migration_status_list.status_list_index_old
 WHERE created_at IS NULL;
