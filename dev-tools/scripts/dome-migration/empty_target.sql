-- Antes de todo — Comprobar que el esquema del Issuer del tenant destino no tiene nada
-- emitido y, si lo que hay son pruebas descartables, vaciarlo.
--
--   psql "$TARGET_DATABASE_URL" -v ON_ERROR_STOP=1 -v schema=dome-dev2_issuer -f empty_target.sql
--   psql "$TARGET_DATABASE_URL" -v ON_ERROR_STOP=1 -v schema=dome-dev2_issuer -v confirm=yes -f empty_target.sql
--
-- Sin confirm solo cuenta: para migrar, todo debe ser 0. Con confirm=yes borra, en una
-- transacción, las emisiones, las listas de estado con sus índices y el registro de
-- instrucciones de revocación (las huellas de búsqueda se borran en cascada con las
-- emisiones). La configuración del tenant (tenant_config, perfiles, firma, clientes de API)
-- no se toca.
--
-- Solo para pruebas descartables, nunca en un tenant con datos reales. Borra también la
-- credencial de administrador del tenant y la de máquina del adaptador si ya estaban
-- emitidas: se vuelven a emitir después de importar.
--
-- El esquema es obligatorio (sin valor por defecto) para no vaciar otro tenant por error.

\if :{?schema}
\else
DO $$ BEGIN RAISE EXCEPTION 'Falta -v schema=<esquema del Issuer del tenant> (por ejemplo, dome-dev2_issuer)'; END $$;
\endif

\echo '== Filas en el destino: todo 0 para migrar'
SELECT 'issuance' AS table_name, COUNT(*) AS count FROM :"schema".issuance
UNION ALL
SELECT 'status_list', COUNT(*) FROM :"schema".status_list
UNION ALL
SELECT 'status_list_index', COUNT(*) FROM :"schema".status_list_index
UNION ALL
SELECT 'revocation_instruction_inbox', COUNT(*) FROM :"schema".revocation_instruction_inbox;

\if :{?confirm}
\if :confirm
BEGIN;

DELETE FROM :"schema".status_list_index;
DELETE FROM :"schema".status_list;
DELETE FROM :"schema".revocation_instruction_inbox;
DELETE FROM :"schema".issuance;

COMMIT;

\echo '== Después de vaciar: todo 0'
SELECT 'issuance' AS table_name, COUNT(*) AS count FROM :"schema".issuance
UNION ALL
SELECT 'status_list', COUNT(*) FROM :"schema".status_list
UNION ALL
SELECT 'status_list_index', COUNT(*) FROM :"schema".status_list_index
UNION ALL
SELECT 'revocation_instruction_inbox', COUNT(*) FROM :"schema".revocation_instruction_inbox;
\endif
\else
\echo 'Solo recuento. Para vaciar (pruebas descartables): -v confirm=yes'
\endif
