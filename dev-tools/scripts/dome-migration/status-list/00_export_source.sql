-- Paso 1 — Exportar las listas de estado del Issuer legacy (BD origen, solo lectura).
--
-- Ejecutar contra la BD origen desde la carpeta donde se quieren los CSV:
--   psql "$SOURCE_DATABASE_URL" -v ON_ERROR_STOP=1 -f 00_export_source.sql
--
-- Genera status_list.csv y status_list_index.csv en el directorio actual.
-- No se exporta issuer.legacy_status_list_index (formato V4, sin uso en EUDIStack).

\copy (SELECT id, purpose, encoded_list, signed_credential, created_at, updated_at FROM issuer.status_list ORDER BY id) TO 'status_list.csv' WITH CSV HEADER

\copy (SELECT id, status_list_id, idx, procedure_id, created_at FROM issuer.status_list_index ORDER BY id) TO 'status_list_index.csv' WITH CSV HEADER

-- Recuentos en origen: deben coincidir con las líneas de los CSV menos la cabecera.
SELECT 'issuer.status_list' AS table_name, COUNT(*) AS count FROM issuer.status_list
UNION ALL
SELECT 'issuer.status_list_index', COUNT(*) FROM issuer.status_list_index;
