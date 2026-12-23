-- Antes de todo — Comprobar que el esquema del Issuer del tenant destino no tiene nada emitido.
--
--   psql "$TARGET_DATABASE_URL" -v ON_ERROR_STOP=1 -v schema=<tenant>_issuer -f empty_target.sql
--
-- Por ejemplo, -v schema=dome_issuer o -v schema=dome-dev2_issuer (con guion, tal cual y sin
-- comillas: el script lo cita).
--
-- Solo lee: cuenta las emisiones, las listas de estado con sus índices y el registro de
-- instrucciones de revocación. Para migrar, todo debe ser 0. Si algún recuento no es 0, la
-- migración se detiene y se investiga de dónde salen esas filas antes de seguir: este script
-- no borra nada.
--
-- El esquema es obligatorio (sin valor por defecto) para no comprobar otro tenant por error.

\if :{?schema}
\else
DO $$ BEGIN RAISE EXCEPTION 'Falta -v schema=<esquema del Issuer del tenant> (por ejemplo, dome_issuer)'; END $$;
\endif

\echo '== Filas en el destino: todo 0 para migrar. Si no, detener la migración e investigar'
SELECT 'issuance' AS table_name, COUNT(*) AS count FROM :"schema".issuance
UNION ALL
SELECT 'status_list', COUNT(*) FROM :"schema".status_list
UNION ALL
SELECT 'status_list_index', COUNT(*) FROM :"schema".status_list_index
UNION ALL
SELECT 'revocation_instruction_inbox', COUNT(*) FROM :"schema".revocation_instruction_inbox;
