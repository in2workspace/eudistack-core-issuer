-- Paso 7 — Borrar el staging, cuando la migración y la prueba funcional están validadas.
--
--   psql "$TARGET_DATABASE_URL" -v ON_ERROR_STOP=1 -f 05_drop_staging.sql

DROP SCHEMA IF EXISTS migration_status_list CASCADE;
