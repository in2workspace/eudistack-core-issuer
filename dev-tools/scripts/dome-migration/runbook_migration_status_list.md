# RUNBOOK — Migración de las listas de estado DOME

## `issuer.status_list` / `issuer.status_list_index` → `<schema>.status_list` / `<schema>.status_list_index`

| Campo | Valor |
|---|---|
| **Tenant** | Cualquier tenant de destino, con `-v schema=<tenant>_issuer`. Obligatorio, sin valor por defecto: en un mismo entorno conviven varios tenants. Por ejemplo, `dome_issuer` para PRD de DOME o `dome-dev2_issuer` para DOME DEV2 |
| **Sistema origen** | Issuer legacy del entorno de DOME que se migra (2.2.23) — IONOS Postgres · schema `issuer` · base `identity` |
| **Sistema destino** | Esquema del Issuer del tenant en EUDIStack / AWS RDS |
| **Volumen de referencia** | SBX: 1 lista y 375 índices (primera ejecución, 2026-06-23) |
| **Revisión** | 1.3 · 2026-12-23 — `-v schema` obligatorio en los SQL; rollback con el esquema entre comillas y su orden respecto a `04_rollback.py`; rutas antiguas de las credenciales `PlainListEntity` (riesgo aceptado) · 1.2 · 2026-12-22 — genérico para cualquier entorno de DOME y tenant de destino; `empty_target.sql` solo cuenta: si el destino no está vacío, la migración se detiene · 1.1 · 2026-12-11 — comprobación y vaciado del destino con `empty_target.sql`; índices sin emisión tras migrar las emisiones; *keepalives* en la conexión · 1.0 · 2026-12-03 — procedimiento ejecutado a mano en SBX, pasado a scripts SQL |

---

## 1. Contexto

Las credenciales emitidas por el Issuer legacy llevan en `credentialStatus` la URL de su lista de estado (Bitstring Status List) y su posición en ella. Si la lista no existe en EUDIStack, la consulta de estado de esas credenciales falla y los verificadores pueden rechazarlas. Esta migración copia las listas y sus índices al esquema del tenant, conservando los `id`, que forman parte de la URL.

Es complementaria de la migración de emisiones ([`runbook_migration_US05.md`](runbook_migration_US05.md)):

- No hay clave foránea entre las tablas de la lista de estado y `issuance`, así que se puede ejecutar antes o después de las emisiones.
- Cada índice apunta a su emisión (`procedure_id` en origen, `issuance_id` en destino). Sin la emisión migrada, la credencial se puede consultar pero no revocar desde EUDIStack. El paso 5 lo comprueba.

```
IONOS (origen)                 CSV            Destino (AWS)
issuer.status_list        ──────────►  [01] staging (migration_status_list)
issuer.status_list_index               [02] validaciones
                                       [03] migración (una transacción)
                                       [04] reconciliación
                                       [05] borrar staging
```

**Principios:**
- El destino debe estar vacío: `03_migrate.sql` lo comprueba y aborta sin escribir.
- Una sola transacción para la migración: o entra todo o nada.
- Solo lectura en origen.

---

## 2. Archivos del proceso

Todos en [`status-list/`](status-list/):

| Archivo | BD | Rol |
|---|---|---|
| `00_export_source.sql` | Origen | Exporta `status_list.csv` y `status_list_index.csv` y muestra los recuentos |
| `01_load_staging.sql` | Destino | Crea el schema `migration_status_list` y carga los CSV (re-ejecutable) |
| `02_validate.sql` | Destino | Validaciones previas: destino vacío, huérfanos, duplicados, fechas vacías |
| `03_migrate.sql` | Destino | Migra staging → tablas del Issuer y ajusta las secuencias |
| `04_reconcile.sql` | Destino | Recuentos, diferencias, integridad, emisiones migradas, secuencias, muestra |
| `05_drop_staging.sql` | Destino | Borra el schema de staging |

Los CSV y las copias de seguridad contienen datos de credenciales: están en `.gitignore` (`*.csv`) y no se suben al repositorio.

---

## 3. Prerrequisitos

- [ ] Cliente `psql` 13 o superior (los scripts usan `\if` y variables de psql)
- [ ] Acceso de lectura a la BD origen (túnel o port-forward al Postgres legacy) en `SOURCE_DATABASE_URL`
- [ ] Acceso a la BD destino en `TARGET_DATABASE_URL` (por ejemplo `postgresql://USER@HOST:5432/eudistack?sslmode=require&keepalives=1&keepalives_idle=30&keepalives_interval=10&keepalives_count=3`; la contraseña, en `PGPASSWORD` o `.pgpass`, nunca en el historial). Los *keepalives* evitan que el RDS corte la conexión mientras espera
- [ ] Esquema del tenant creado y con Flyway aplicado (existen `status_list` y `status_list_index`)
- [ ] El tenant no ha emitido nada todavía: sus tablas de lista de estado deben estar vacías (sección 7.1). Se comprueba con `empty_target.sql`, en la carpeta `dome-migration/` (solo cuenta; **si algún recuento no es 0, la migración se detiene** y se investiga):
  ```bash
  psql "$TARGET_DATABASE_URL" -v ON_ERROR_STOP=1 -v schema=<schema> -f <ruta>/empty_target.sql
  ```
- [ ] **Probarlo primero en local** (Docker) con los CSV reales, antes de STG o PRD
- [ ] **PRD únicamente:** snapshot manual de RDS antes de empezar

---

## 4. Paso a paso

Todos los comandos se ejecutan desde la carpeta donde están (o van a estar) los CSV. `schema` es el esquema del Issuer del tenant destino y es obligatorio: los SQL se detienen si falta. Con guion hay que pasarlo igual, sin comillas: los scripts lo citan (p. ej. `-v schema=dome-dev2_issuer`).

### 4.1 Paso 1 — Exportar del origen

```bash
psql "$SOURCE_DATABASE_URL" -v ON_ERROR_STOP=1 -f <ruta>/status-list/00_export_source.sql
```

Comprobar que los CSV tienen una línea más que el recuento mostrado (la cabecera):

```bash
wc -l status_list.csv status_list_index.csv
```

Ejemplo, SBX: `issuer.status_list` 1, `issuer.status_list_index` 375.

### 4.2 Copia de seguridad del destino

Aunque el destino deba estar vacío, se guarda su estado antes de tocarlo:

```bash
pg_dump "$TARGET_DATABASE_URL" --data-only --column-inserts \
  --table='<schema>.status_list' --table='<schema>.status_list_index' \
  --file=status-list-target-backup.sql
```

Con un esquema con guion, la tabla va entre comillas dobles (p. ej. `--table='"dome-dev2_issuer".status_list'`).

### 4.3 Paso 2 — Cargar el staging

```bash
psql "$TARGET_DATABASE_URL" -v ON_ERROR_STOP=1 -f <ruta>/status-list/01_load_staging.sql
```

Los recuentos del final deben coincidir con los del paso 1.

### 4.4 Paso 3 — Validaciones previas

```bash
psql "$TARGET_DATABASE_URL" -v ON_ERROR_STOP=1 -v schema=<schema> -f <ruta>/status-list/02_validate.sql
```

Cada bloque indica el resultado esperado. No continuar si alguno no coincide:

| Validación | Si falla |
|---|---|
| Tablas destino | Falta Flyway en el esquema del tenant |
| Destino vacío | Ver sección 7.1 |
| Índices sin lista | El CSV de listas está incompleto: repetir el paso 1 |
| `(status_list_id, idx)` o `procedure_id` repetidos | Violarían las restricciones `UNIQUE` del destino. Revisar el origen antes de seguir |
| Fechas vacías | `created_at`/`updated_at` son `NOT NULL` en destino. Decidir qué valor usar antes de seguir |

### 4.5 Paso 4 — Migrar

```bash
psql "$TARGET_DATABASE_URL" -v ON_ERROR_STOP=1 -v schema=<schema> -f <ruta>/status-list/03_migrate.sql
```

Bloquea las dos tablas, comprueba que están vacías, inserta con los mismos `id` (`format = 'bitstring_vc'`, `procedure_id` → `issuance_id`) y ajusta las secuencias al `id` máximo. Ejecutarlo con el Issuer sin tráfico en ese tenant.

### 4.6 Paso 5 — Reconciliar

```bash
psql "$TARGET_DATABASE_URL" -v ON_ERROR_STOP=1 -v schema=<schema> -f <ruta>/status-list/04_reconcile.sql
```

| Comprobación | Esperado |
|---|---|
| Recuentos | staging = destino |
| Filas que faltan / datos distintos | 0 |
| Índices sin lista | 0 |
| Índices sin emisión migrada | Si las emisiones aún no están migradas (US05), el número de índices pendientes: volver a ejecutar `04_reconcile.sql` después del ETL. Con las emisiones migradas, lo esperable es 0. Si no lo es, una hipótesis a comprobar es que en el origen se borraran emisiones que tenían índice: el índice se exporta y la emisión no. Para confirmarlo, buscar esos `issuance_id` como `procedure_id` en `issuer.credential_procedure` del origen. No impiden migrar, pero sus credenciales no se podrán revocar desde EUDIStack |
| Secuencias | último valor ≥ `id` máximo |

### 4.7 Paso 6 — Prueba funcional

Con el Issuer apuntando a la BD migrada:

1. Abrir la URL de `credentialStatus` de una credencial migrada: devuelve la lista.
2. Comprobar que la posición (`statusListIndex`) de esa credencial corresponde al índice migrado y su estado es el esperado.
3. Verificar la credencial (Verifier): no falla por el estado.
4. Emitir una credencial nueva en el tenant: no choca con los `id` ni con los índices migrados.
5. Si las emisiones están migradas, revocar una credencial de prueba migrada y comprobar que la lista cambia.

### 4.8 Paso 7 — Borrar el staging

```bash
psql "$TARGET_DATABASE_URL" -v ON_ERROR_STOP=1 -f <ruta>/status-list/05_drop_staging.sql
```

Borrar después los CSV y la copia de seguridad de la máquina local.

---

## 5. Rollback

El destino estaba vacío antes de la migración, así que deshacerla es vaciarlo y reiniciar las secuencias. **Solo** si el tenant no ha emitido ni revocado nada después; si lo ha hecho, esas filas también se borrarían.

Va después de deshacer las emisiones (`04_rollback.py`, runbook US05 §10, que da el orden completo): `04_rollback.py` no toca las listas, y sus índices quedan huérfanos hasta este paso. El esquema va entre comillas dobles (con guion no funciona sin ellas):

```sql
BEGIN;
TRUNCATE TABLE "<schema>".status_list_index, "<schema>".status_list RESTART IDENTITY;
COMMIT;
```

La copia del paso 4.2 sirve de evidencia de que el destino estaba vacío.

---

## 6. Mapeo

| Origen (`issuer`) | Destino (`<schema>`) | Nota |
|---|---|---|
| `status_list.id` | `status_list.id` | Se conserva: forma parte de la URL de la lista |
| `status_list.purpose` | `status_list.purpose` | |
| — | `status_list.format` | `'bitstring_vc'`: el Issuer legacy solo generaba ese formato |
| `status_list.encoded_list` | `status_list.encoded_list` | Bits del estado, sin cambios |
| `status_list.signed_credential` | `status_list.signed_credential` | Copia directa (sección 7.3) |
| `status_list.created_at`, `updated_at` | Iguales | |
| `status_list_index.id`, `status_list_id`, `idx` | Iguales | |
| `status_list_index.procedure_id` | `status_list_index.issuance_id` | Mismo concepto, columna renombrada. Coincide con el `issuance_id` que deja la migración de emisiones |
| `issuer.legacy_status_list_index` | — | No se migra: formato V4, sin uso en EUDIStack |

---

## 7. Notas

### 7.1 El destino debe estar vacío

La migración conserva los `id`. Si el tenant ya ha emitido alguna credencial en EUDIStack, ya tiene una lista con el `id` 1 que chocaría con la del origen, y `03_migrate.sql` aborta. Por eso, en un tenant nuevo, **la migración se hace antes de emitir nada en él** (incluidas credenciales técnicas, como la de administrador del tenant o la de máquina del adaptador, que se emiten después de migrar). Si `empty_target.sql` encuentra filas, la migración se detiene y se investiga de dónde salen. Estos scripts no vacían el destino ni renumeran.

### 7.2 La URL de la lista cambia de ruta

En el Issuer legacy la lista se publicaba en `/w3c/v1/credentials/status/{id}`. En EUDIStack el Issuer cuelga de `/issuer`. Las credenciales migradas siguen llevando la URL antigua, así que la distribución de CloudFront del dominio del Issuer del entorno tiene que enrutar también `/w3c/v1/credentials/status/*` al Issuer. Vale para cualquier entorno: antes del cambio de DNS, comprobar que la distribución del dominio del Issuer de ese entorno tiene la regla. Por ejemplo, en SBX está en `eudistack-platform-iac`, `env/stg/cloudfront_dome_sbx.tf`; los demás entornos necesitan la suya.

### 7.3 `signed_credential` se copia tal cual

La lista firmada que se sirve es la del origen hasta que cambia algún estado: entonces el Issuer la vuelve a firmar con la identidad de emisor del tenant. Esto solo es correcto si esa identidad es la misma con la que firmaba el Issuer legacy (mismo `iss`) y si la URL de la lista no cambia (sección 7.2). Comprobarlo con una credencial real del origen antes de migrar.

### 7.4 Credenciales con estado `PlainListEntity`

Las credenciales legacy cuyo `credentialStatus` es de tipo `PlainListEntity` no necesitan nada de esta migración: el Verifier de EUDIStack no consulta su lista y las acepta siempre como no revocadas (`PlainListEntityVerifier`, solución temporal mientras dure la retirada del sistema legacy). Consecuencia: **la revocación de esas credenciales no se comprueba**. Una credencial de este tipo revocada en origen seguirá aceptándose.

Además, algunas tienen la lista en la ruta antigua `https://issuer.<dominio>/backoffice/v1/credentials/status/<n>` (en DEV2, 53 vigentes de 485). Después del cambio de DNS nadie sirve esa ruta (no hay regla de CloudFront para `/backoffice/*` y el Issuer de EUDIStack no la tiene): un verificador ajeno a EUDIStack que compruebe su estado recibe un 404. Tampoco se pueden revocar desde EUDIStack: el Issuer responde `not_revocable`. **Riesgo aceptado**.

### 7.5 Restricciones más estrictas en el destino

`status_list_index` tiene `UNIQUE (issuance_id)`, `UNIQUE (status_list_id, idx)` y la clave foránea a `status_list(id)`. Por eso `02_validate.sql` busca duplicados antes de migrar.

---

## 8. Orden de ejecución resumido

```
[ ] 1. psql origen  → 00_export_source.sql      <- CSV + recuentos
[ ] 2. pg_dump      → copia del destino           <- aunque esté vacío
[ ] 3. psql destino → 01_load_staging.sql         <- recuentos = paso 1
[ ] 4. psql destino → 02_validate.sql             <- todo 0 / sin filas
[ ] 5. psql destino → 03_migrate.sql              <- una transacción
[ ] 6. psql destino → 04_reconcile.sql            <- todo 0; secuencias >= máximo
[ ] 7. Prueba funcional (4.7)
[ ] 8. psql destino → 05_drop_staging.sql
[ ] 9. Borrar CSV y copia local
```
