# RUNBOOK — Migración ETL Credenciales DOME

## `issuer.credential_procedure` → `<tenant>_issuer.issuance`, e identificador de perfil (paso 5)

| Campo | Valor |
|---|---|
| **Tenant** | Cualquier tenant de destino, con `TARGET_SCHEMA` = `<tenant>_issuer` (sección 4.2). Obligatorio, sin valor por defecto: en un mismo entorno conviven varios tenants. Por ejemplo, `dome_issuer` para PRD de DOME o `dome-dev2_issuer` para DOME DEV2 |
| **Sistema origen** | `issuer.credential_procedure` del entorno de DOME que se migra (Issuer 2.2.23) — IONOS Postgres · schema `issuer` · base `identity` |
| **Sistema destino** | `<tenant>_issuer.issuance` — EUDIStack / AWS RDS |
| **Volumen de referencia** | 1 224 registros (primer CSV de PRD de DOME; cada entorno tiene el suyo) |
| **Revisión** | 1.9 · 2026-12-23 — correcciones de la revisión: `TARGET_SCHEMA` obligatorio en todos los scripts (también en el 05, su rollback y los SQL de listas); el 02 termina con código 1 si algún bloque se aborta; el paso 5 comprueba los seis perfiles legacy y `--allow-enabled` documentado; las `VerifiableCertification` salen como `SKIPPED_UNKNOWN_STORED_TYPE`; `TARGET_DATABASE_URL` definida; orden de la vuelta atrás completa (con las listas de estado); borrar `issuance_staging` y `migration_audit` al terminar · 1.8 · 2026-12-22 — genérico para cualquier entorno de DOME y tenant de destino; `empty_target.sql` solo cuenta (si el destino no está vacío, la migración se detiene); las `VerifiableCertification` en el paso 5; no volver a habilitar los perfiles legacy · 1.7 · 2026-12-17 — añadido paso 5 (`06_set_credential_type.py`): identificador de perfil de cada emisión migrada, con su rollback · 1.6 · 2026-12-11 — comprobación y vaciado del destino con `empty_target.sql` (prerrequisitos); `\cd` antes del `\copy` · 1.5 · 2026-12-10 — exportación (4.1) con `\copy` en una sola línea y sesión de solo lectura · 1.4 · 2026-12-03 — tenant destino configurable (`TARGET_SCHEMA`, admite guion); el ETL rellena `last_changed_at` y `subject_search` y fuerza el reindexado de identificadores de búsqueda (issuer V20–V22) · 1.3 · 2026-10-16 — añadido rollback del paso 4 (`05_backfill_created_at_rollback.py`) · 1.2 · 2026-10-15 — una fecha posterior a `updated_at` deja de ser aviso y omite la fila (`SKIPPED_AFTER_UPDATED_AT`) · 1.1 · 2026-10-14 — añadido paso 4 (backfill de `created_at`) |

---

## 1. Contexto

La base de datos legacy `identity` (IONOS) de cada entorno de DOME (SBX, DEV2, PRD…) almacena las credenciales en `issuer.credential_procedure`. EUDIStack v3 introduce un modelo de issuance reestructurado en `<tenant>_issuer.issuance`, en el esquema del tenant de destino. Esta migración traslada los registros al nuevo schema mediante tres scripts Python que deben ejecutarse en orden.

Los scripts operan sobre un CSV extraído de la fuente (lectura única, sin acceso directo a la BD origen). El destino recibe los datos en dos fases — staging → issuance — con reconciliación auditable al final.

```
IONOS (origen)                CSV          Destino (AWS): <tenant>_issuer
issuer.credential_procedure  ──────►  [01] staging
                                       [02] issuance
                                       [03] reconciliación
                                       [05] backfill created_at
                                       [06] identificador de perfil (credential_type)
```

**Principios de diseño:**
- Idempotente — re-ejecutable sin duplicar datos (`ON CONFLICT DO NOTHING`).
- Sin acceso directo a la BD origen — sólo lectura del CSV ya extraído.
- `credential_decoded` y `credential_encoded` nunca se loguean (PII + material criptográfico).

---

## 2. Archivos del proceso

| Archivo | Rol |
|---|---|
| `config.py` | Lee toda la configuración desde variables de entorno / `.env` |
| `status_mapping.py` | Mapeo canónico `credential_status` origen → destino |
| `subject_search.py` | Forma de búsqueda del `subject` (copia de `SubjectSearch.normalize` del issuer) |
| `01_load_staging.py` | Carga CSV a `<TARGET_SCHEMA>.issuance_staging` |
| `02_etl_migrate.py` | ETL: transforma y mueve staging → issuance + auditoría |
| `03_reconcile.py` | Reconciliación: conteos, hashes, informe Markdown |
| `04_rollback.py` | Rollback controlado de la migración (opcional) |
| `05_backfill_created_at.py` | Post-migración: rellena `created_at` vacío a partir de la fecha del JSON de la credencial |
| `05_backfill_created_at_rollback.py` | Rollback del backfill: devuelve a `NULL` el `created_at` de las filas que rellenó (opcional) |
| `06_set_credential_type.py` | Post-migración: da a cada emisión migrada el identificador de su perfil (`credential_type`), para que la encuentre el filtro por tipo del portal. Incluye el rollback (`--rollback`) |
| `empty_target.sql` | Antes de todo: cuenta lo que ya hay en el esquema del tenant destino (emisiones, listas de estado, instrucciones de revocación). Solo lee |
| `requirements.txt` | Dependencias Python (`psycopg2-binary`, `python-dotenv`) |
| `.env` | Credenciales y rutas (no commitear) |
| `.env.example` | Plantilla de `.env` |

Las listas de estado (`issuer.status_list` y `issuer.status_list_index`) se migran aparte, con los scripts SQL de [`status-list/`](status-list/): ver [`runbook_migration_status_list.md`](runbook_migration_status_list.md).

---

## 3. Prerrequisitos

- [ ] Python 3.11 o superior instalado
- [ ] Cliente `psql` disponible (para extraer el CSV de IONOS)
- [ ] Acceso de red desde esta máquina a la BD destino (AWS RDS o Docker local)
- [ ] Schema del tenant destino (`TARGET_SCHEMA`) ya existente en la BD destino, con Flyway del issuer aplicado hasta la versión actual (incluidas V20–V22)
- [ ] `TARGET_DATABASE_URL` definida para los SQL que se lanzan con `psql`: la cadena de conexión a la BD destino, sin contraseña (la contraseña, en `PGPASSWORD` o en `~/.pgpass`). Por ejemplo, `export TARGET_DATABASE_URL="host=<host-destino> port=5432 dbname=<base> user=<usuario> sslmode=require"` (en PowerShell, `$env:TARGET_DATABASE_URL = "..."`)
- [ ] El tenant destino no ha emitido nada: `psql "$TARGET_DATABASE_URL" -v ON_ERROR_STOP=1 -v schema=<TARGET_SCHEMA> -f empty_target.sql` da todo 0. **Si algún recuento no es 0, la migración se detiene** y se investiga de dónde salen esas filas antes de seguir: con emisiones previas la reconciliación no cuadra y las listas de estado chocan. Estos scripts no vacían el destino
- [ ] CSV extraído de IONOS y disponible localmente (ver paso 4.1)
- [ ] Archivo `.env` configurado con las credenciales correctas (ver paso 4.2)
- [ ] **PRD únicamente:** snapshot manual de RDS tomado antes de empezar (ver sección 10)

Instalar dependencias (una sola vez, en un entorno virtual):

```bash
python -m venv .venv
# Linux / macOS
source .venv/bin/activate
# Windows
.venv\Scripts\activate

pip install -r requirements.txt
```

---

## 4. Paso a paso

### 4.1 Extraer CSV de IONOS

Conectar con `psql` a la BD de IONOS (base `identity`, esquema `issuer`; en DOME, usuario `identity_issuer`) y exportar la tabla completa. El orden de columnas debe ser exactamente el del `\copy` siguiente.

En `psql`, un comando con barra invertida (`\copy`, `\cd`…) termina al final de la línea y se come lo que venga detrás en ella: cada `\copy` va en **una sola línea** y se pega solo. `\copy` escribe en la carpeta de trabajo de `psql`, no en la de la shell desde la que se abrió: el `\cd` va antes (sin él, si `psql` está en `/`, falla con *Permission denied*). Pegar los comandos de uno en uno:

```sql
SET default_transaction_read_only = on;
```
```sql
\cd <carpeta donde dejar el CSV>
```
```sql
\copy (SELECT procedure_id, credential_id, credential_format, credential_decoded, credential_encoded, credential_status, organization_identifier, subject, valid_until, credential_type, operation_mode, signature_mode, email, created_at, created_by, updated_at, updated_by, notification_id FROM issuer.credential_procedure ORDER BY procedure_id) TO 'credential_procedure.csv' WITH CSV HEADER
```
```sql
SELECT credential_status, count(*) FROM issuer.credential_procedure GROUP BY 1 ORDER BY 1;
```

El `SET` deja la sesión en solo lectura (evita escribir en el origen por error). `COPY <n>` debe coincidir con la suma del recuento por estado. En la misma sesión se pueden exportar las listas de estado (`status-list/00_export_source.sql`, runbook de listas §4.1) y los reintentos (`procedure-retry/00_export_source.sql` del adaptador) con `\i <ruta del script>`.

O desde la shell, sin sesión interactiva:

```bash
psql "host=<IONOS_HOST> port=5432 dbname=identity user=<IONOS_USER> sslmode=require" \
  -c "\copy (SELECT procedure_id, credential_id, credential_format, credential_decoded, credential_encoded, credential_status, organization_identifier, subject, valid_until, credential_type, operation_mode, signature_mode, email, created_at, created_by, updated_at, updated_by, notification_id FROM issuer.credential_procedure ORDER BY procedure_id) TO 'credential_procedure.csv' WITH CSV HEADER"
```

Transferir el CSV resultante a la máquina donde se ejecutarán estos scripts.

> **Seguridad:** El CSV contiene PII (`email`, `subject`) y material criptográfico (`credential_decoded`, `credential_encoded`). Tratar según la política de clasificación de datos y eliminar una vez confirmada la migración.

---

### 4.2 Configurar el entorno

Copiar `.env.example` a `.env` y rellenar con los valores reales:

```bash
cp .env.example .env
```

Editar `.env`:

```dotenv
DB_HOST=<host-destino>
DB_PORT=5432
DB_NAME=<nombre-base-de-datos>
DB_USER=<usuario>
DB_PASSWORD=<contraseña>
DB_SSLMODE=disable          # Docker local: disable | AWS RDS (STG/PRD): require

# Esquema del Issuer del tenant destino: <tenant>_issuer. Obligatorio: sin él, los scripts no arrancan.
# Con guion se escribe tal cual, sin comillas: los scripts lo citan (p. ej. dome-dev2_issuer).
TARGET_SCHEMA=<tenant>_issuer

CSV_INPUT_PATH=/ruta/al/credential_procedure.csv
REPORT_OUTPUT_DIR=./reports/
```

> **Nunca commitear `.env` al repositorio.**

---

### 4.3 Paso 1 — Cargar staging

```bash
python 01_load_staging.py
```

**Salida esperada (primera ejecución):**

```
─── 01_load_staging  summary ────────────────────
  Total rows in CSV  : 1224
  Rows inserted      : 1224
  Rows skipped       : 0  (already existed — ON CONFLICT DO NOTHING)
─────────────────────────────────────────────────
```

**Re-ejecución (idempotente):**

```
  Rows inserted      : 0
  Rows skipped       : 1224  (already existed — ON CONFLICT DO NOTHING)
```

---

### 4.4 Paso 2 — ETL: transformar y migrar

Ejecutar primero en dry-run para validar las transformaciones sin escribir nada en BD:

```bash
python 02_etl_migrate.py --dry-run
```

Si el dry-run es correcto, ejecutar la migración real:

```bash
python 02_etl_migrate.py
```

**Salida esperada:**

```
─── 02_etl_migrate  summary ─────────────────────
  Total rows processed : 1224
  OK                   : 1224
  HASH_MISMATCH        : 0
  SKIPPED              : 0
  Chunk errors         : 0
─────────────────────────────────────────────────
```

Re-ejecutar es seguro — `ON CONFLICT DO NOTHING` se aplica tanto en `issuance` como en `migration_audit`.

Columnas que el issuer actual añade y que el ETL escribe (las filas insertadas por el script no pasan por la aplicación):

| Columna | Valor | Por qué |
|---|---|---|
| `last_changed_at` (V21) | `COALESCE(updated_at, created_at, now())` | El mismo backfill que hizo V21. La API de consulta ordena y pagina por ella |
| `subject_search` (V22) | `subject` normalizado con `subject_search.py` | Sin ella, la búsqueda por nombre no encuentra las credenciales migradas |

Al terminar una ejecución real, el script vacía `search_identifier_index_state` del tenant (V20). El proceso en segundo plano del issuer (cada 5 min) vuelve a calcular entonces las huellas de los identificadores de búsqueda de todos los procesos, incluidos los migrados. Sin este paso, las entradas del catálogo que ya estaban indexadas antes de la carga no indexarían nunca las filas migradas. Comprobar tras unos minutos que la tabla vuelve a tener filas y que `issuance_search_identifier` tiene huellas de las credenciales migradas.

---

### 4.5 Paso 3 — Reconciliación

```bash
python 03_reconcile.py
```

El script escribe un informe Markdown y su checksum SHA-256 en `./reports/`.

**Salida esperada al final de la ejecución:**

```
─── 03_reconcile  summary ───────────────────────
  Staging rows      : 1224
  Issuance rows     : 1224
  Difference        : 0
  HASH_MISMATCH     : 0
  SKIPPED           : 0
  Tampered hashes   : 0
  Aggregate hash    : d46054e1...
  Report            : ./reports/migration_report_20260629_113947.md
─────────────────────────────────────────────────

RECONCILIATION PASSED — migration looks good.
```

Código de salida `0` = éxito. Código `1` = discrepancia (ver sección 9).

---

### 4.6 Paso 4 — Backfill de `created_at`

Ejecutar **después** de que el paso 3 termine en `RECONCILIATION PASSED`.

**Por qué es necesario:** una parte del histórico llega a `<TARGET_SCHEMA>.issuance` con `created_at = NULL`, y el ETL lo copia tal cual:

- Credenciales emitidas antes de la migración `V7` del issuer v2 (2025-11-05), que añadió la columna `created_at` sin rellenar las filas existentes.
- Credenciales emitidas por el issuer v2 desde la versión 2.2.11 (2026-01-29): por un bug de auditoría (id preasignado sin `@Version`), Spring Data nunca rellenaba `created_at` ni `created_by`.

El script toma la fecha del JSON de la credencial (`credential_data_set`), por este orden de prioridad: `validFrom`, `vc.validFrom`, `issuanceDate`, `vc.issuanceDate`. No inventa valores: las filas sin fecha válida se dejan sin tocar y se informan para revisión manual. Lo mismo ocurre si la fecha encontrada es posterior al `updated_at` de la fila, porque es imposible como fecha de creación. `created_by` no es recuperable y sigue a `NULL`.

Ejecutar primero en dry-run y revisar el CSV generado en `./reports/`:

```bash
python 05_backfill_created_at.py --dry-run
```

Si el dry-run es correcto, ejecutar el backfill real:

```bash
python 05_backfill_created_at.py
```

**Salida esperada** (los recuentos dependen del entorno):

```
─── 05_backfill_created_at  summary ──────────
  Schema                     : dome_issuer
  Rows with created_at NULL  : <n>
    OK (validFrom)                      : <n1>
    OK (vc.validFrom)                   : <n2>
  Rows updated               : <n>
  Rows skipped (review)      : 0
  Rows with warnings (review): <w>  (updated anyway; see 'warnings' in the report)
    MIDNIGHT_UTC                        : <w1>
    SHARED_TIMESTAMP                    : <w2>

    credential_type                 rows  created_at (UTC)                   warnings
    LABEL_CREDENTIAL                  89  2024-08-22T00:00:00+00:00          MIDNIGHT_UTC, SHARED_TIMESTAMP
    ...

  Report                     : ./reports/backfill_created_at_dome_issuer_YYYYMMDD_HHMMSS.csv
─────────────────────────────────────────────────────
```

Código de salida `0` = todas las filas rellenadas. Código `1` = hay filas sin rellenar (ver sección 9).

**Avisos (`warnings`):** en LabelCredential y VerifiableCertification (y en las primeras LEARCredentialMachine) el `validFrom` venía en la petición de emisión, así que puede no ser el momento de emisión. Esas filas **se rellenan igualmente**, pero el informe las marca en la columna `warnings` para revisión. Los avisos no cambian lo que se escribe ni el código de salida.

| Aviso | Significado |
|---|---|
| `MIDNIGHT_UTC` | Fecha exactamente a las 00:00:00.000 UTC — típico de una fecha puesta a mano |
| `SHARED_TIMESTAMP` | La misma fecha exacta en 3 o más filas — copiada de la petición, no generada al emitir |
| `FUTURE` | Fecha posterior al momento de ejecución |

Ejemplo, SBX (2026-10-14): 107 filas con aviso de 1.156 — 89 LabelCredential y 6 VerifiableCertification a `2024-08-22T00:00:00Z`, 7 LabelCredential a `2025-09-24T09:56:59.296Z` y 5 LEARCredentialMachine a `2024-01-01T08:00:00Z`. Se decidió dejarlas con la fecha del JSON.

- **Idempotente:** solo lee filas con `created_at IS NULL` y el `UPDATE` vuelve a comprobarlo, así que nunca sobrescribe un valor existente.
- **Sin PII en logs ni en el informe:** solo se registran `issuance_id`, resultado, fuente y fecha asignada.
- `--schema <schema>`: esquema del tenant. Si no se pasa, el de `TARGET_SCHEMA`; sin ninguno de los dos, el script no arranca.
- No toca `last_changed_at`: una fila que llegó sin `created_at` ni `updated_at` conserva como `last_changed_at` el momento de la migración.
- **Ejecutarlo con el issuer sin tráfico** (por ejemplo, dentro de la ventana de cutover): el script no incrementa `version`, así que una escritura concurrente del issuer sobre la misma fila podría volver a dejar `created_at` a `NULL`.
- **Guardar el CSV de la ejecución real** (el que no lleva `_dry-run`) fuera de la máquina si hace falta: es la única entrada del rollback de este paso (sección 10). `reports/` está en `.gitignore`, así que solo existe en el equipo que ejecutó el backfill.

---

### 4.7 Paso 5 — Identificador de perfil (`credential_type`)

**Por qué es necesario:** el ETL copia `credential_type` como lo guardaba el Issuer de origen (`LEAR_CREDENTIAL_EMPLOYEE`, `LEAR_CREDENTIAL_MACHINE`, `LABEL_CREDENTIAL`). Ninguna entrada del catálogo tiene esos nombres, así que el filtro por tipo del portal no encuentra las emisiones migradas. El script les pone el identificador de su perfil, que deduce de la propia credencial:

| Tipo de la credencial | `@context` | `credential_type` nuevo |
|---|---|---|
| `LEARCredentialEmployee` | `…/lear_credential_employee/w3c/v3` | `learcredential.employee.w3c.3` |
| `LEARCredentialEmployee` | `…/2025/credentials/learcredentialemployee/v2` | `learcredential.employee.w3c.2` |
| `LEARCredentialEmployee` | `…/credentials/learcredentialemployee/v1`, `…/2022/credentials/learcredential/v1` | `learcredential.employee.w3c.2` (aproximado: el formato DOME v1 no tiene perfil propio; el `w3c.1` describe el v3) |
| `LEARCredentialMachine` | `…/lear_credential_machine/w3c/v2`, `…/2025/credentials/learcredentialmachine/v2` | `learcredential.machine.w3c.2` |
| `LEARCredentialMachine` | `…/2022/credentials/machine/v1` | `learcredential.machine.w3c.1` |
| `gx:LabelCredential` | cualquiera | `gx.labelcredential.w3c.1` |

Lo que no reconoce no lo toca: queda en el informe con el motivo (`SKIPPED_*`). Las `VerifiableCertification` no tienen perfil y siempre salen ahí. No cambia la credencial ni `updated_at` / `last_changed_at`.

**Antes de ejecutarlo, en este orden:**

- [ ] Portal de administración 3.15.2 o posterior y wallet 3.23.1 o posterior, que muestran las credenciales legacy con el perfil vigente (EUD-392).
- [ ] Issuer 3.19.0 o posterior, cuyo filtro por tipo no distingue la versión (parámetro `all_versions`). Con una versión anterior, las migradas siguen sin aparecer.
- [ ] Los seis perfiles legacy deshabilitados en el tenant. Si están habilitados, el portal muestra las migradas con ellos, y les faltan campos (por ejemplo, el número de serie). El script comprueba los seis, aunque las filas no usen alguno (uno habilitado sigue publicado), y se detiene si encuentra alguno:
  ```sql
  UPDATE "<TARGET_SCHEMA>".tenant_credential_profile
     SET enabled = FALSE, version = version + 1, updated_at = now()
   WHERE enabled AND credential_configuration_id IN (
     'learcredential.employee.w3c.1', 'learcredential.employee.w3c.2', 'learcredential.employee.w3c.3',
     'learcredential.machine.w3c.1', 'learcredential.machine.w3c.2', 'gx.labelcredential.w3c.1');
  ```
  Los vigentes (`learcredential.employee.w3c.4`, `learcredential.machine.w3c.3`, `gx.labelcredential.w3c.2`) no se tocan. El Issuer tarda hasta 5 minutos en aplicarlo.

```bash
python 06_set_credential_type.py --dry-run   # revisar el resumen y el CSV
python 06_set_credential_type.py
```

`--allow-enabled` lo ejecuta aunque haya perfiles legacy habilitados (el resumen los lista como aviso). Solo para un ensayo o un caso decidido: en una migración real, deshabilitarlos antes.

Guardar el CSV de la ejecución real fuera de la máquina si hace falta: es la entrada del rollback (`reports/` está en `.gitignore`). Código de salida `0` = todas las filas con perfil; `1` = hay filas sin cambiar, para revisar; `2` = detenido sin escribir nada (perfiles habilitados, o no existe el esquema).

**`VerifiableCertification`:** no tienen perfil. Su tipo guardado (`VERIFIABLE_CERTIFICATION`) no es ninguno de los nombres legacy que el script reconoce, así que se las salta con el motivo `SKIPPED_UNKNOWN_STORED_TYPE` y se quedan con el tipo antiguo. No se borran. Como siempre hay alguna en DOME, el script termina con código `1`: si todas las filas del informe sin cambiar son `VerifiableCertification`, no es un error.

**No volver a habilitar los perfiles legacy** después del paso 5: el portal mostraría las migradas con ellos, sin algunos campos en el detalle.

- **Idempotente:** solo lee filas cuyo `credential_type` no es ya un identificador de perfil.
- **Todo o nada:** una sola transacción.
- **Índice de búsqueda:** vacía `search_identifier_index_state`, como el ETL, para que el Issuer reindexe el tenant.

---

## 5. Validación post-migración

> Las consultas usan `dome_issuer` (PRD de DOME): sustituirlo por el esquema del tenant (con guion, entre comillas dobles, p. ej. `"dome-dev2_issuer"`).

Ejecutar estas consultas en la BD destino para verificar el estado:

```sql
-- Conteo total migrado
SELECT COUNT(*) FROM dome_issuer.issuance
WHERE issuance_id IN (SELECT source_record_id FROM dome_issuer.migration_audit);

-- Distribución de estados en destino
SELECT credential_status, COUNT(*) AS n
FROM dome_issuer.issuance
WHERE issuance_id IN (SELECT source_record_id FROM dome_issuer.migration_audit)
GROUP BY credential_status
ORDER BY n DESC;

-- Verificar que no quedan HASH_MISMATCH en la auditoría
SELECT outcome, COUNT(*) AS n
FROM dome_issuer.migration_audit
GROUP BY outcome;

-- Verificar integridad del audit (sin registros manipulados)
SELECT COUNT(*) AS tampered
FROM dome_issuer.migration_audit
WHERE outcome = 'OK'
  AND source_hash IS DISTINCT FROM target_hash;

-- Tras el paso 4: no deben quedar filas sin created_at (0 esperado)
SELECT credential_type, COUNT(*) AS n
FROM dome_issuer.issuance
WHERE created_at IS NULL
GROUP BY credential_type;

-- Emisiones por tipo y estado (antes y después del paso 5). Después del paso 5 no queda
-- ninguna LEAR_CREDENTIAL_EMPLOYEE, LEAR_CREDENTIAL_MACHINE ni LABEL_CREDENTIAL; sí pueden
-- quedar VERIFIABLE_CERTIFICATION
SELECT credential_type, credential_status, COUNT(*)
FROM dome_issuer.issuance
GROUP BY ROLLUP (credential_type, credential_status) ORDER BY 1, 2;

-- Perfiles habilitados del tenant: ninguno legacy después del paso 5
SELECT credential_configuration_id FROM dome_issuer.tenant_credential_profile WHERE enabled ORDER BY 1;
```

**Ejemplo de resultados esperados (primer CSV de PRD de DOME; cada entorno da los suyos):**

| Estado destino | Recuento estimado |
|---|--:|
| `EXPIRED` | 522 |
| `VALID` | 289 |
| `WITHDRAWN` | ~378 (DRAFT + PEND_SIGNATURE + WITHDRAWN origen) |
| `REVOKED` | 33 |
| `ARCHIVED` | ~2 (ISSUED origen — datos de prueba) |
| `ISSUED` | 0 (PEND_DOWNLOAD sin registros en PRD) |

**Verificar integridad del informe de reconciliación:**

```powershell
# Windows (PowerShell)
$expected = (Get-Content migration_report_YYYYMMDD_HHMMSS.md.sha256).Split(' ')[0]
$actual   = (Get-FileHash migration_report_YYYYMMDD_HHMMSS.md -Algorithm SHA256).Hash.ToLower()
$expected -eq $actual
```

```bash
# Linux / macOS
sha256sum -c migration_report_YYYYMMDD_HHMMSS.md.sha256
```

El aggregate hash es distinto en cada entorno. Guardarlo del informe como evidencia post-cutover.

---

## 6. Interpretar el informe de reconciliación

El informe Markdown en `./reports/` contiene las siguientes secciones:

| Sección | Qué indica |
|---|---|
| **Row counts** | Filas en staging vs. issuance; `Difference` debe ser `0 ✅` |
| **Integrity checks** | HASH_MISMATCH, SKIPPED y Tampered hashes; todos deben ser `0 ✅` |
| **Aggregate verification hash** | SHA-256 de todos los `target_hash` OK — guardar como evidencia post-cutover |
| **Status transformations** | Conteo por mapeo de estado; validar contra la distribución conocida |
| **HASH_MISMATCH records** | `issuance_id` con discrepancia de hash (vacío si todo es correcto) |
| **RECONCILIATION PASSED / FAILED** | Veredicto final — ✅ o ❌ |

---

## 7. Mapeo de estados

Decisiones acordadas con PO. No modificar sin nueva validación.

| Estado origen (`credential_status`) | Estado destino | Motivo |
|---|---|---|
| `EXPIRED` | `EXPIRED` | Copia directa |
| `DRAFT` | `WITHDRAWN` | Oferta nunca canjeada — en v3 los DRAFT >1 mes pasan automáticamente a WITHDRAWN |
| `VALID` | `VALID` | Copia directa |
| `REVOKED` | `REVOKED` | Copia directa |
| `PEND_SIGNATURE` | `WITHDRAWN` | Nunca firmados, 6–11 meses de antigüedad — misma semántica "nunca canjeado" que DRAFT |
| `ISSUED` | `ARCHIVED` | Los registros de PRD son datos de prueba dejados en estado de error |
| `PEND_DOWNLOAD` | `ISSUED` | 0 registros en PRD; equivalente semántico más cercano |
| `WITHDRAWN` | `WITHDRAWN` | Equivalente directo — consistente con DRAFT y PEND_SIGNATURE |

Cualquier valor no listado provoca `UnmappedStatusError` y aborta el chunk actual. Añadir el nuevo valor a `STATUS_MAP` en `status_mapping.py` tras confirmar con PO el estado destino correcto.

---

## 8. Campos descartados del origen

Los siguientes campos de `issuer.credential_procedure` no tienen equivalente en `<TARGET_SCHEMA>.issuance` y se descartan durante la migración. Es una decisión acordada, no una omisión accidental.

| Campo origen | Motivo del descarte |
|---|---|
| `operation_mode` | Concepto eliminado en EUDIStack v3 |
| `signature_mode` | Concepto eliminado en EUDIStack v3 |
| `notification_id` | ID interno de notificación legacy, sin equivalente en v3 |

Estos campos siguen disponibles en `<TARGET_SCHEMA>.issuance_staging`, que persiste después del ETL y puede consultarse para trazabilidad.

---

## 9. Errores frecuentes y soluciones

### ERROR: `EnvironmentError: Required environment variable 'DB_HOST' is not set`

**Causa:** El archivo `.env` no existe o la variable está vacía.
**Solución:** Copiar `.env.example` a `.env` y rellenar todos los campos obligatorios.

---

### ERROR: `psycopg2.OperationalError: could not connect to server`

**Causa:** Host, puerto, credenciales incorrectas, o red inaccesible.
**Solución:**
1. Verificar conectividad: `psql -h $DB_HOST -p $DB_PORT -U $DB_USER -d $DB_NAME`
2. Si el destino es AWS RDS, asegurar que `DB_SSLMODE=require` en `.env`.
3. Si es Docker local, verificar que el contenedor esté levantado.

---

### ERROR: `SSL connection required` / `SSL off`

**Causa:** `DB_SSLMODE` no coincide con el requerimiento del servidor.
**Solución:** Usar `DB_SSLMODE=require` para AWS RDS, `DB_SSLMODE=disable` para Docker local.

---

### ERROR: `Schema <TARGET_SCHEMA> does not exist` (exit code 2)

**Causa:** Las migraciones Flyway no se han ejecutado en el entorno destino.
**Solución:** Ejecutar el pipeline de Flyway en el entorno correspondiente antes de lanzar el ETL.

---

### ERROR: `UnmappedStatusError: No mapping defined for credential_status='XXXX'`

**Causa:** La BD origen contiene un valor de `credential_status` no contemplado en `STATUS_MAP`.
**Solución:**
1. Identificar el valor en cuestión del mensaje de error.
2. Consultar con PO qué estado destino corresponde.
3. Añadir la entrada a `STATUS_MAP` en `status_mapping.py`.
4. Re-ejecutar el script 02 (idempotente — no duplicará los ya migrados).

---

### ERROR: `RECONCILIATION FAILED` — diferencia de filas ≠ 0

**Causa:** Algún chunk del script 02 abortó por error y no todas las filas se migraron.
**Solución:**
1. Revisar los logs del script 02 para identificar el chunk fallido.
2. Corregir el problema de fondo (generalmente un `UnmappedStatusError`).
3. Re-ejecutar `python 02_etl_migrate.py` — las filas ya migradas se saltarán.
4. Re-ejecutar `python 03_reconcile.py` para regenerar el informe.

---

### ERROR: `RECONCILIATION FAILED` — Tampered hashes > 0

**Causa:** Se han modificado directamente los valores de `target_hash` en `<TARGET_SCHEMA>.migration_audit` después de la migración.
**Solución:** Investigar quién modificó la tabla de auditoría. Si la integridad está comprometida, hacer rollback y re-ejecutar la migración completa.

---

### WARNING: `05_backfill_created_at` termina con `Rows skipped (review)` > 0

**Causa:** Alguna fila no tiene una fecha utilizable en `credential_data_set`, o la que tiene no es coherente con la propia fila. El resultado indica el motivo:

| Resultado | Significado |
|---|---|
| `SKIPPED_INVALID_JSON` | `credential_data_set` vacío o no es un objeto JSON válido |
| `SKIPPED_NO_DATE` | El JSON no contiene `validFrom` ni `issuanceDate` (ni en raíz ni bajo `vc`) |
| `SKIPPED_UNPARSEABLE_DATE` | Hay fecha, pero no es ISO-8601 válida |
| `SKIPPED_AFTER_UPDATED_AT` | Hay fecha válida, pero es posterior al `updated_at` de la fila — imposible como fecha de creación. La fecha descartada aparece en la columna `created_at` del CSV para poder revisarla |

**Solución:**
1. Localizar las filas afectadas en el CSV de `./reports/` (columna `outcome`).
2. Decidir con PO el valor a asignar (por ejemplo, `updated_at`) y aplicarlo manualmente por `issuance_id`.
3. Re-ejecutar el script es seguro: solo procesa las filas que siguen con `created_at IS NULL`.

---

## 10. Rollback

### Prerrequisito obligatorio en PRD — snapshot de RDS

> **⚠️ TOMAR SNAPSHOT ANTES DE EJECUTAR EL ETL EN PRD**
>
> Crear un snapshot manual de la instancia RDS justo antes de ejecutar el script 01 en producción. Es el fallback de último recurso si el rollback SQL falla. Retención mínima: 90 días.
>
> ```bash
> aws rds create-db-snapshot \
>   --db-instance-identifier <eudistack-prd-instance> \
>   --db-snapshot-identifier dome-migration-pre-etl-YYYYMMDD
> ```
>
> El rollback SQL descrito abajo solo funciona si `<TARGET_SCHEMA>.issuance` no ha recibido escrituras de producto entre el ETL y el rollback. Si hubo escrituras, restaurar desde el snapshot es la única opción segura.

---

### Orden de la vuelta atrás completa

Cada script deshace solo su paso. `04_rollback.py` borra las emisiones migradas, pero no toca las listas de estado: los índices de `status_list_index` de esas emisiones quedan huérfanos (apuntan a un `issuance_id` que ya no existe) hasta que se deshacen las listas. Para volver al estado anterior a la migración, en este orden:

1. Paso 5: `06_set_credential_type.py --rollback <CSV de la ejecución real>` (más abajo).
2. Paso 4: `05_backfill_created_at_rollback.py`, si se ejecutó el 05 (más abajo).
3. Emisiones: `04_rollback.py`.
4. Listas de estado: [`runbook_migration_status_list.md`](runbook_migration_status_list.md) §5.

Si se migró también el wallet y los reintentos, la guía de la migración de platform-dev (`guia-migrar-datos-dome.md` §5.1) da el orden de todo.

---

### Rollback con `04_rollback.py` (recomendado)

Lee los IDs exactos de `migration_audit` y elimina únicamente las filas que insertó este ETL, dentro de una única transacción.

```bash
# Ver qué se borraría sin ejecutar nada
python 04_rollback.py --dry-run

# Rollback con confirmación interactiva (escribe 'ROLLBACK' para confirmar)
python 04_rollback.py

# Rollback sin confirmación + vaciar también issuance_staging
python 04_rollback.py --yes --staging
```

**Salida esperada (dry-run):**

```
─── 04_rollback  plan ───────────────────────────────
  Filas en migration_audit          : 1224
  Filas en issuance (a eliminar)    : 1224
  Limpiar issuance_staging          : no
─────────────────────────────────────────────────────
[DRY-RUN] No se ha borrado nada.
```

**Salida esperada (rollback ejecutado):**

```
─── 04_rollback  resultado ──────────────────────────
  Filas eliminadas de issuance      : 1224
  Filas restantes en issuance       : 0
  Filas restantes en migration_audit: 0
─────────────────────────────────────────────────────
Rollback completado. Puedes volver a ejecutar 01 → 02 → 03.
```

| Flag | Cuándo usarlo |
|---|---|
| `--dry-run` | Verificar el plan antes de ejecutar |
| `--yes` | Sin confirmación interactiva (automatización, CI) |
| `--staging` | Vacía también `issuance_staging` además de `issuance` y `migration_audit` |

---

### Rollback manual (alternativa SQL)

**Solo staging cargado (script 01 ejecutado, script 02 no):**

```sql
TRUNCATE TABLE dome_issuer.issuance_staging;
```

**Staging + ETL completados (scripts 01 y 02 ejecutados):**

```sql
-- Eliminar filas migradas
DELETE FROM dome_issuer.issuance
WHERE issuance_id IN (SELECT source_record_id FROM dome_issuer.migration_audit);

-- Limpiar el registro de auditoría
TRUNCATE TABLE dome_issuer.migration_audit;

-- Opcional: limpiar staging también
TRUNCATE TABLE dome_issuer.issuance_staging;
```

> El rollback elimina únicamente las filas que insertó esta migración. No afecta a ninguna fila creada por flujos normales de producto — los `issuance_id` de `procedure_id` son UUIDs únicos del sistema origen y no colisionan.

Tras el rollback, corregir el problema, re-extraer el CSV si es necesario, y volver a empezar desde el paso 4.3.

---

### Rollback del paso 4 (backfill de `created_at`)

`04_rollback.py` **no** cubre el paso 4: borra las filas migradas en lugar de deshacer el backfill. Para devolver a `NULL` solo el `created_at` que rellenó `05_backfill_created_at.py`, usar `05_backfill_created_at_rollback.py` con el CSV de la **ejecución real** del paso 4:

```bash
# Ver qué se revertiría sin ejecutar nada
python 05_backfill_created_at_rollback.py --report reports/backfill_created_at_dome_issuer_YYYYMMDD_HHMMSS.csv --dry-run

# Rollback con confirmación interactiva (escribe 'ROLLBACK' para confirmar)
python 05_backfill_created_at_rollback.py --report reports/backfill_created_at_dome_issuer_YYYYMMDD_HHMMSS.csv
```

| Flag | Uso |
|---|---|
| `--report <csv>` | Obligatorio. Informe de la ejecución real del paso 4. Se rechaza un informe `_dry-run` (lista lo que se habría escrito, no lo que se escribió) y uno generado para otro schema |
| `--dry-run` | Verificar el plan antes de ejecutar |
| `--yes` | Sin confirmación interactiva |
| `--schema <schema>` | Schema del tenant; si no se pasa, el de `TARGET_SCHEMA` (uno de los dos es obligatorio). Debe coincidir con el del informe |

Solo revierte las filas con `outcome = OK` del informe **cuyo `created_at` sigue siendo exactamente el valor escrito por el backfill**. El plan clasifica el resto sin tocarlo:

| Estado | Significado | Acción |
|---|---|---|
| to revert | `created_at` conserva el valor del backfill | Se devuelve a `NULL` |
| already NULL | Ya está a `NULL` (p. ej. rollback repetido) | Nada |
| changed since | Tiene otro valor: alguien lo cambió tras el backfill | Se deja; revisar a mano |
| not found | El `issuance_id` ya no existe | Se deja; revisar a mano |

Todo ocurre en una única transacción: si el número de filas revertidas no coincide con el plan (cambio concurrente), no se escribe nada y basta con volver a ejecutarlo. Código de salida `0` = todo revertido; `1` = quedan filas para revisión, o se canceló.

**Sin el CSV:** si el informe se ha perdido, la alternativa es la copia de los `issuance_id` que tenían `created_at IS NULL`, tomada antes del backfill:

```sql
UPDATE dome_issuer.issuance
   SET created_at = NULL
 WHERE issuance_id IN (SELECT issuance_id FROM dome_issuer.bkp_created_at_null_YYYYMMDD);
```

### Rollback del paso 5 (`credential_type`)

Con el CSV de la **ejecución real**. Solo restaura las filas que conservan el valor que puso el script, en una transacción:

```bash
python 06_set_credential_type.py --rollback reports/set_credential_type_dome_issuer_YYYYMMDD_HHMMSS.csv --dry-run
python 06_set_credential_type.py --rollback reports/set_credential_type_dome_issuer_YYYYMMDD_HHMMSS.csv
```

---

## 11. Orden de ejecución resumido

```
[ ] 0. psql -f empty_target.sql             <- todo 0; si no, detener e investigar
[ ] 1. psql → exportar CSV desde IONOS
[ ] 2. Copiar CSV a esta máquina
[ ] 3. Configurar .env (credenciales destino, DB_SSLMODE, ruta CSV)
[ ] 4. python -m venv .venv && pip install -r requirements.txt
[ ] 5. python 01_load_staging.py           <- carga staging
[ ] 6. python 02_etl_migrate.py --dry-run  <- validar transformaciones
[ ] 7. python 02_etl_migrate.py            <- ETL real
[ ] 8. python 03_reconcile.py              <- reconciliación + informe
[ ] 9. Revisar informe en ./reports/       <- debe terminar en RECONCILIATION PASSED
[ ] 10. python 05_backfill_created_at.py --dry-run  <- revisar CSV en ./reports/
[ ] 11. python 05_backfill_created_at.py            <- backfill real; Rows skipped debe ser 0
[ ] 12. Guardar el CSV de la ejecución real         <- entrada del rollback del paso 4
[ ] 13. Deshabilitar los perfiles legacy del tenant (4.7)
[ ] 14. python 06_set_credential_type.py --dry-run  <- revisar resumen y CSV
[ ] 15. python 06_set_credential_type.py            <- guardar el CSV: entrada del rollback del paso 5
                                                      (código 1 con solo VerifiableCertification sin cambiar: correcto)
[ ] 16. No volver a habilitar los perfiles legacy
[PRD] Guardar aggregate hash del informe como evidencia post-cutover
[ ] 17. Aceptada la migración (sección 12): borrar issuance_staging, migration_audit y los CSV
```

En caso de error en cualquier paso: ver sección 9 (errores frecuentes) o ejecutar `python 04_rollback.py --dry-run` para evaluar el estado antes de decidir si revertir. Si el problema está en el paso 4, el rollback es `05_backfill_created_at_rollback.py --dry-run` (sección 10).

---

## 12. Al terminar

Cuando la migración esté aceptada y ya no se vaya a deshacer, borrar los datos de trabajo: contienen datos personales y material criptográfico.

```sql
DROP TABLE "<TARGET_SCHEMA>".issuance_staging;   -- copia del CSV de origen
DROP TABLE "<TARGET_SCHEMA>".migration_audit;    -- sin ella ya no hay 04_rollback.py
```

Y de la máquina: el CSV de origen y los informes de `reports/`, salvo los CSV de las ejecuciones reales de los pasos 4 y 5 si todavía puede hacer falta deshacerlos (guardarlos en un sitio protegido, no en el equipo).
