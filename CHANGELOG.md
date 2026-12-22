# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed (hotfix/cgcom-ux-improvements, pending client approval)

- **`credential_deleted` marks the list (UX review CGCOM, point 6)**: when a wallet rejects an attestation it already received, the process is withdrawn and the attestation's position in the status list is marked in the same transaction (`RevocationWorkflow.withdrawDeliveredDraft`), with a `Revocation` audit event of origin `WalletNotification`. Before, the process was withdrawn first and the revocation, which only accepts `VALID`, failed silently: the list was never marked (EUD-4 prd §3.4, AC-11; EUD-329 tech-debt). A draft never delivered (no list position) is only withdrawn. If the list or the withdrawal fails, nothing changes and no `WalletNotificationReceived` is staged. `credential_failure` (no decision in time) is unchanged: the process stays a draft so the holder can get a new offer.

### Changed (hotfix/cgcom-ux-improvements, pending client approval)

- **One display name, "DoctorID"** (`doctorid.sd.1`), in English and Spanish, and the Spanish claim labels in sentence case ("Número de colegiado", "Colegio de médicos", "Habilitado para ejercer"). Changed in the vendored copies of this repo (`dev-tools/credentials/profiles`, test catalogue).
- **CGCOM logo in the emails** (`email-branding.yaml`, tenant `cgcom`), with the PNG of `eudistack-platform-assets`.

**Deploy note (DoctorID name):** the Issuer reads the profiles from `CREDENTIAL_PROFILES_PATH` (EFS, `/mnt/efs/schemas`), not from this repo, and loads them at start-up. Their source is `eudistack-platform-dev/dev-tools/schemas`, changed in the same hotfix. In each environment: merge that change, run `efs-files-sync` for `issuer-core` (nothing runs it on merge), then deploy this version. The display name is not stored in the database, so no catalogue entry has to be updated.

### Changed (EUD-406, version 3.20.0)

- **EUD-406 — Any delivery mode for any type** (EUD-254 design 1.1 AD-9). The schema ceiling is the three modes, `email`, `ui` and `direct`, for every known type, whether bound to its holder or not; what a tenant offers is still its catalogue entry. A type bound to its holder is no longer refused `direct` with 409 `delivery_mode_not_eligible`, a tenant administrator may save `direct` for it in the catalogue, and an entry filled from its type file gets the three modes. A mode the tenant does not offer is still 409.
- **EUD-406 — The holder key depends on the delivery mode** (EUD-254 step 12, AD-8). With `direct`, a type bound to its holder requires `holder_key`, an EC P-256 public JWK. With `email` or `ui`, `holder_key` is refused for every type, since the attestation is bound to the key the wallet proves when it redeems the offer. Both refusals are 400 `invalid_holder_key`, are audited as `InvalidRequestData` and create nothing. A `holder_key` sent with `email` or `ui` was ignored before.
- **EUD-406 — No exempt types** (EUD-254 AD-8, ends EUD-168 AD-8). The LEARCredentialMachine types (`learcredential.machine.sd.1`, `learcredential.machine.w3c.3`) are bound to their holder like any other: by `email` or `ui` to the key of the wallet's proof, by `direct` to `holder_key`. At the Credential Endpoint the `cnf` and `mandatee.id` come only from the key proof, and a redemption without one is refused with the OID4VCI proof error. The binding invariant applies to every profile: one with `cnf_required` and no `proof_types_supported` stops the Issuer, naming the type and the field. The vendored machine profiles declare `cryptographic_binding_methods_supported` `["did:key"]` and `proof_types_supported` `jwt` `ES256`.
- **EUD-406 — The key of a jwk proof is checked like `holder_key`** (EC-03). At the Credential Endpoint the jwk of a key proof must be an EC P-256 public key: it becomes `cnf.jwk` with only `kty`, `crv`, `x` and `y`, its coordinates at their fixed length, and the holder's `did:key` (`mandatee.id`) is derived from it. A proof with another key type or curve, or one from which no `did:key` can be derived, is refused with `invalid_proof` and nothing is signed; before, such a proof could leave the `mandatee.id` of the request next to the wallet's `cnf`. It applies to every type bound to its holder.
- **EUD-406 — The holder key is never stored** (EUD-254 AD-10, TD-16 first version). The Issuer stops writing and reading `issuance.holder_cnf`; the column stays and a later version drops it. A row written before this version keeps its value, which is ignored.

### Removed (EUD-406, version 3.20.0)

- **EUD-406 — The exemption and what depended on it**: `HolderBindingExemption`, `HolderCnfJson`, `HolderKey.fromCnf`, the `InvalidHolderKeyException` handler of the Credential Endpoint and the `credential.holder_cnf.invalid` audit event.

**Deploy note (EUD-406):** this version does not start with the former machine profiles. In each environment, before deploying it: merge the profiles of `eudistack-platform-dev` (same order), run `efs-files-sync` for `issuer-core` with `restart_service` **unticked**, and check that it finished. Rolling this version back requires rolling those profiles back too. **Before any rollback to an earlier version**, move to `WITHDRAWN` the `DRAFT` issuances of `learcredential.machine.*` with `delivery` `ui` or `email` created by this version: they carry no `holder_cnf`, and an earlier version with the former profiles would redeem them without a key proof and sign the SD-JWT machine (`learcredential.machine.sd.1`) without `cnf`, as a bearer attestation (code review EUD-406, W3). A machine offer pending at the deploy is redeemed with a key proof; the redeploy empties the offer cache anyway.

**Employees without `direct` (EUD-406):** a `direct` saved in a tenant's catalogue for a type bound to its holder that is not a machine was dropped by the delivery ceiling until now, and becomes effective with this version (EUD-254 AD-9). For a `learcredential.employee.*` the issuance form would then offer "Directo", and issuing that way fails with `400`, because the form generates a holder key only for machines. Decision: an employee does not offer `direct`. Checked on 2026-12-17: DEV `sandbox` had it on `learcredential.employee.sd.1` and it was set to `email,ui`; DEV and STG now have no employee entry with `direct` and no entry with no modes (`NULL`, which this version would fill at start-up with the new ceiling, `direct` included). Nothing is left to do before deploying to them. Before PRO, check the same in every tenant: no `learcredential.employee.*` entry with `direct` or with no modes; any one found is set to `email,ui`.

It can happen again: with this version, a tenant created afterwards, or an employee type enabled without declaring its modes, gets `direct,email,ui`. Until that is solved in code, set the employee entries of a new tenant to `email,ui`. Other bound types (PID, doctorid) are not offered by the issuance form; through the API, `direct` on them requires the caller's `holder_key`.

**STG (EUD-406):** not deployed to STG until Roger Miret confirms whether anyone in DOME issues machines by `ui` or `email` and expects the machine to use them; without that answer it stays in DEV.

### Added (EUD-392, version 3.19.0)

- **EUD-392 — `all_versions` in the listing and the search of issuance processes.** Optional boolean, `false` by default, of `GET /api/v1/issuances` and of the body of `POST /api/v1/issuances/search`. With `true`, `credential_configuration_id` stands for every version of its type and format: `learcredential.employee.w3c.4` also returns the processes issued with `learcredential.employee.w3c.3` and earlier, never the `sd` ones. An entry without a version is compared as it is. It needs `credential_configuration_id` (400 otherwise), reaches the trace as one more filter and is part of the cursor. Without it nothing changes, the cursors already given included.

**Deploy note (EUD-392):** before the portal that sends `all_versions`: an earlier Issuer rejects the field in the body of the search.

### Fixed (EUD-405, version 3.18.1)

- **EUD-405 — The revocation reason no longer reaches the application log** (security convention SEC-23). The revocation lines of the `AUDIT` log (`credential.revoke.attempted`, `credential.revoked`, `credential.revoke.failed`, and `credential.revoke.skipped` and `credential.revoke.failed` of the revocation instructions of the queue) carried the free-text reason in `reason`, where a name or a document number typed by the operator stayed in clear in the console and in OpenObserve. They now carry `reasonProvided` (`true`/`false`) and `reasonLength` (code points of the sanitized reason, at most 280; `0` without one). The full reason stays only in the `Revocation` event of the encrypted audit trail (EUD-247 AD-6), with no change of shape. Logs already written are not purged: they expire with each environment's retention.
- **EUD-405 — Invisible Unicode format characters are stripped** (category Cf: zero-width characters U+200B–U+200F, bidirectional controls U+202A–U+202E and U+2066–U+2069, U+2060, U+FEFF...). `LogSanitizer` drops them from every value it sanitizes for a log line, besides the control characters, NEL, LS and PS; the `revocation_reason` of the `Revocation` event drops them too, before the JWT redaction, so a token split by zero-width spaces is still redacted. The length limit applies afterwards. Consequences: a reason made only of them is `not-provided` in the `Revocation` event, and `POST /api/v1/issuances/{id}/revocation` rejects it with `400` and the violation `reason` `is required`, as it already did with one made only of control characters; a revocation-instruction `messageId` that contains one is rejected as a permanent error, like one with control characters; the zero-width joiner of a composed emoji is dropped, so it shows as its parts.

### Changed (EUD-390, version 3.18.0)

- **EUD-390 — The Issuer compiles without the private audit starter** (DT-002 AD-12). Gradle builds in two modes, chosen by `enableAudit`: it turns on by itself with GitHub Packages credentials (`GITHUB_TOKEN` or `gpr.token`) and is forced with `-PenableAudit=true|false`. Forced on without credentials, the build fails with a message instead of falling back to the public mode.
  - **Public mode** (no credentials, an outside clone or a PR from a fork): no GitHub Packages repository, no starter, only `src/main` and `src/test`; the audit trail is the no-op.
  - **Full mode**: the starter in `auditImplementation` (its version is declared only there), the source sets `src/audit` (`StarterAuditTrailAdapter`, `IssuerAuditContextResolver`, `MachineAuditAccessTokenProvider`) and `src/auditTest` (their tests, `AuditOutboxFlowIT` and `IssuanceSearchIT` (it asserts the search trail in `public.audit_outbox`, so it needs the real publisher)), the `auditTest` task in `check`, and `bootJar` with the audit classes in `BOOT-INF/classes` and the starter in `BOOT-INF/lib`. JaCoCo and SonarCloud count `src/audit`; the SBOM includes the starter.
- **EUD-390 — The audit trail never turns off in silence**: the no-op adapter logs a WARN when it is created, and with `auditoria.required=true` (`AUDIT_REQUIRED`, default `false`) the service does not start on it. With `auditoria.publisher.enabled=true` on a build without the adapter, `AuditAdapterGuard` stops the start-up and says so.
- **EUD-390 — ArchUnit**: the rule of the `shared` classes no longer lists the classes moved to `src/audit` and excludes `AccessTokenActor`, which stays in `src/main` (it does not import the starter) but whose only user, `IssuerAuditContextResolver`, is in `src/audit`, out of the reach of `src/test`.
- **EUD-390 — Dockerfile**: `ARG ENABLE_AUDIT`, empty by default (Gradle decides by the credentials), passed to Gradle as `-PenableAudit` only when it has a value. `GITHUB_ACTOR` and `GITHUB_TOKEN` stay empty by default and only in the build stage. `SKIP_TESTS=true` also skips `auditTest`.
- **EUD-390 — CI**: the shared workflows of `eudistack-devops-workflows` build every PR in public mode without any secret (an import of `com.eudistack.auditoria` in `src/main` or `src/test` fails it) and in full mode only on PRs of this repository; `cd-dev.yml` and `release.yml` pass `enable-audit: true`, so DEV, STG and PRO images are built with the starter and their JAR is checked before it is published.

**Deploy note (EUD-390):** the shared workflows are merged (in2workspace/eudistack-devops-workflows#7) and `pr.yml`, `cd-dev.yml`, `release.yml` and `codeql.yml` point at their merge commit `9c891b0`. `AUDIT_REQUIRED=true` goes to DEV and STG through the IaC once the new image runs there. Import the project in the IDE with `enableAudit=true` (credentials in `~/.gradle/gradle.properties`) to see `src/audit`.

### Added (tenant power domain, version 3.17.0)

- **Power domain of a tenant.** `public.tenant_registry` gets the nullable column `power_domain`: the domain of the powers (`Power.domain`) the tenant recognizes. Every power decision -- the recognition of the user type, the powers the actions require (E6) and the grant rules (E3, E4, E5 and E9) -- compares with it instead of the tenant name, so tenant `dome-dev2` with `power_domain = DOME` accepts the credentials of client DOME (`domain: "DOME"`) and their administrators grant DOME powers without E9; a power of domain `dome-dev2` is then foreign there. Null or blank keeps the tenant name: nothing changes for any other tenant. The data tenant does not change: schemas, `search_path`, the `tenant` claim the token must carry, the platform tenant and the audit trail stay the tenant name. A `power_domain` that is a platform domain (`EUDISTACK`) is ignored with a warning, so it never makes the platform's power a tenant's. Read with the active tenants of the registry, cached 5 minutes: a change in the database applies within that time. A decision where the power domain is not the tenant name carries `powerDomain` in its trace.

**Deploy note (power domain):** apply `ALTER TABLE public.tenant_registry ADD COLUMN IF NOT EXISTS power_domain VARCHAR(64);` in every environment BEFORE deploying this version (the table belongs to eudistack-platform-dev, not to the Issuer's Flyway): without the column the Issuer cannot read the tenant registry and answers every tenant request with an error. Then set it where needed, for example `UPDATE public.tenant_registry SET power_domain = 'DOME' WHERE schema_name = 'dome-dev2';`.

### Changed (EUD-270, breaking, version 3.16.3)

- **EUD-270 — The issuance listing is paginated, with the query contract** (EUD-255 design 1.1, AD-1, AD-3). `GET /api/v1/issuances` answers `issuances` and `next_cursor` (`null` on the last page) instead of every process at once in `credential_procedures`. Each summary is flat, with the contract names: `id`, `life_cycle_status`, `credential_configuration_id`, `credential_format`, `email`, `delivery`, `valid_from`, `valid_until`, `created`, `created_by` and `updated`. Pages by key on (`last_changed_at`, `issuance_id`), newest change first: `limit` 1–200 (50 by default) and an opaque `cursor` (base64url with the position and a digest of the filters). Filters `life_cycle_status` (one or more) and `credential_configuration_id`, combinable; `tenant` only from the platform tenant, which otherwise gets the same page from every active tenant, merged by position. A shape error (`limit`, a filter, an unreadable cursor or one asked with other filters) is `400 invalid_request` with one violation per field, checked before the permission and never repeating the value.
- **EUD-270 — The detail of an issuance process has the contract shape.** `GET /api/v1/issuances/{id}` answers every field of the summary at the top level, with the same names, plus the attestation data in `credential`; `procedure_id`, `lifeCycleStatus` and `CredentialDetails` are gone. From the platform tenant the process is looked up in every tenant and comes with its `tenant`. An id that is not a UUID is `400 invalid_request` with a violation of `id`, checked before the permission and never echoed (it was `BAD_REQUEST`).
- **EUD-270 — The query trace is strict** (AD-7), instead of the best effort of EUD-244: the listing, the search and the detail stage `IssuanceQueried` / `IssuanceDetailAccessed` in a transaction of their own, and if the outbox refuses it they answer `500 internal_error` with no data. `IssuanceQueried` carries the filters as the request gave them, by their API names, and `returned_count`. The detail decides the permission itself, on the organization stored with the process, so every refusal leaves a strict `Denied`: `PolicyDenied` (no permission, token of another tenant) and `IssuanceNotFound` (unknown or out of scope). A refusal whose trace fails is `internal_error`, never the business answer.
- **EUD-270 — A query whose processes cannot be read is `500 internal_error`** (AD-3, ES-01), the contract code, instead of the generic `INTERNAL_SERVER_ERROR`: a tenant schema or the tenant registry that fails while listing, searching or reading a detail fails the whole request, so a page missing a tenant never reads as complete.
- **EUD-270 — A query without the tenant of the request is `403 tenant_not_resolved`** (EUD-255 design §1, ES-07), before its shape, its permission or its trace. Without `X-Tenant`, the listing and the search answered `403 tenant_mismatch` and the detail `500 internal_error`.

### Added (EUD-270)

- **EUD-270 — `POST /api/v1/issuances/search`** (EUD-255 FR-05, FR-11), with the scope, filters, order and pages of the listing. The body is `application/json` (any other type is `415`) and is checked before the permission: unknown or duplicated fields, both or neither criterion, half an identifier, a `subject` under 3 characters once compared (without spaces nor accents), bytes that are not UTF-8, types and lengths are `400 invalid_request`, and no violation repeats a value.
  - **By name** (`subject`, AD-9): the processes whose subject contains the text, ignoring case and accents. The issuance process gets `subject_search` (migration V22, a Java migration that backfills existing rows with the same normalization the search uses), with a GIN trigram index.
  - **By business identifier** (`identifier_type` and `identifier`, AD-4, AD-5): the processes whose search identifier of that type has the fingerprint of the value with the tenant key (EUD-267). Only the fingerprint goes past the use case: the persistence refuses a value in clear and the cursor carries the fingerprint, never an unkeyed hash. A type no catalogue entry of the tenant declares is `400 unknown_identifier_type`, traced first as a `Denied`; a catalogue or a tenant key that cannot be read is `500 internal_error`. From the platform tenant it needs `tenant`, an active one, and uses its catalogue and key.
  - The text or value searched appears only in the audit trail: never in a log, an observation, a response or another table.
- **EUD-270 — `last_changed_at` of the issuance process** (AD-2, migration V21), its creation or its last change of state, which orders the listing; technical writes do not move it. Backfilled from `updated_at`, with the two indexes of the order. Set on creation by `SearchIdentifierIndexer.saveWithFingerprints` and on every real change of state by the domain setter.

**Deploy note (EUD-270):** deploy in the same window as the admin portal that reads the new listing and detail (`eudistack-mfe-credential-manager`, EUD-255 AD-8); before it, the database must have `pg_trgm` in `public` (`db_init` of eudistack-platform-iac, like `uuid-ossp`), which V22 needs for its index. The search by identifier needs the tenant keys of EUD-267; the listing, the detail and the search by name do not.

### Changed (license gate, version 3.16.2)

- **Own Base45 codec instead of the EUPL-1.2 library.** The signing of `cwt_vc` writes the deflated COSE in Base45 with `Base45Codec` (RFC 9285), and `io.github.ehn-digital-green-development:base45:0.0.3` is removed, with its license exception in `.github/license-exceptions.json`: the exception expired on 2026-11-25 and the license gate (EUD-220) blocked every build. The output does not change: before the library left, the codec wrote and read exactly what it wrote for 4096 random inputs, and what it wrote for every byte value stays as golden vectors. An ArchUnit rule keeps `nl.minvws` out. The `cwt_vc` path of the signer, which had no test, now has one.

### Fixed (EUD-371, version 3.16.1)

- **EUD-371 — A revocation requested without a reason keeps its audit event.** The `Revocation` event of a requested revocation (`revocation_origin = Request`) carries `revocation_reason = not-provided` when the request has no reason, or one that is empty once cleaned (EUD-247 design AD-2). It went without the field, which the audit API rejects (`AuditEventRejected`, `InvalidEvent`), so a revocation asked for through the obsolete `POST /w3c/v1/credentials/status/revoke` left no event in the tenant's audit trail. A reason that comes is sent as before; a revocation caused by a wallet notification keeps none.

### Added (EUD-267, version 3.16.0)

- **EUD-267 — Fingerprints of the search identifiers of each issuance process** (FR-11 and AC-14 of EUD-254, FR-09 and AC-10 of EUD-169): when a process is created, one fingerprint is stored for each search identifier that its catalog entry declares and its attestation contains (`issuance_search_identifier`, migration V20), in the same transaction as the process: no process is stored without its fingerprints, and none is stored for missing data. The value is normalized (every whitespace removed, upper case with `Locale.ROOT`, every other character kept) and fingerprinted with HMAC-SHA256 and the tenant's secret key, kept outside the database (Parameter Store `SecureString`, `issuer.search-identifiers.key-parameter` with `{tenant}`; derived from a seed only with the `local` profile). The single component (`SearchIdentifierFingerprinter`) is the one the query API will use to search. Fingerprints appear in no response, log or trace. Without the key, an issuance of a type with search identifiers fails with 500 and writes nothing; other types do not need it.
- **EUD-267 — Background calculation for what was already issued**: right after a catalog change of the search identifiers and every 5 minutes (`issuer.search-identifiers.backfill-cron`), the processes of every entry not indexed with its current identifiers and tenant key are fingerprinted again from their stored attestation data: initial load, an identifier added, changed or removed, and a rotated key (`search_identifier_index_state`). Each fingerprint records the key it was computed with (`key_id`, never the key): a process fingerprinted with a rotated key by an instance that still had the old one cached (up to an hour) is also computed again, so no process is left unfindable after a rotation with several instances. An instance that finds an entry indexed with another key reads the key again from Parameter Store before indexing (instead of waiting for its cache to expire), so instances do not index the tenant back and forth during a rotation.

**Deploy note (EUD-267):** before the first issuance of a type with search identifiers in an environment, create one `SecureString` per tenant (32 random bytes in base64, `openssl rand -base64 32`) at `/eudistack/<env>/config/apps/issuer-core/search-identifier-keys/<tenant>` with the `tool-ssm-<env>` workflow of eudistack-platform-iac, and set `ISSUER_SEARCH_IDENTIFIER_KEY_PARAMETER=/eudistack/<env>/config/apps/issuer-core/search-identifier-keys/{tenant}` (eudistack-platform-iac, branch `feature/EUD-267-search-identifier-keys`). The task role already reads that path; the issuer starts without it. Changing the value of a key is a rotation: the background calculation fingerprints the tenant again.

### Changed (EUD-267)

- **EUD-267 — Recipient pseudonym with the tenant's secret key** (TD-20 of EUD-254): `RecipientPseudonymizer` uses a key derived from the tenant's secret key instead of the tenant id. The requester of the volume limits and idempotency (EUD-269) no longer uses it: it is a SHA-256 scoped to the tenant, stored only as an HMAC with the idempotency secret.
- **EUD-267 — With `main` (EUD-244, EUD-268): the process, its fingerprints and its `IssuanceRequested` commit in one transaction**, in `direct` and in `email` / `ui`. Without the tenant key, the issuance of a type with search identifiers is answered `500 persistence_failed` and nothing is stored.
- **EUD-267 — The requester digest of the volume limits and idempotency changes** (EUD-269): on the first deploy, the counters of the current minute restart and an idempotency key sent before it is not recognised for 24 hours.
- **EUD-267 — `IssuanceService.saveIssuance` is removed**: every process is created through `SearchIdentifierIndexer.saveWithFingerprints`, so none can be stored without its fingerprints. A failed insert is still logged.
- **EUD-267 — Several instances recomputing the same process at once** (the background calculation runs on the same cron in each) overwrite each other's fingerprints (`ON CONFLICT ... DO UPDATE`) instead of failing on the primary key and stopping the tenant's calculation until the next run.
- **EUD-267 — Build: the test JVM gets 1 GB**, and the ArchUnit rule of the `shared` classes reuses the classes ArchUnit already imported: the cached Spring contexts of the integration tests no longer fitted in Gradle's default 512 MB.

### Changed (EUD-268, breaking, version 3.15.0)

- **EUD-268 — One delivery mode per issuance.** `delivery` of `POST /api/v1/issuances` takes exactly `email`, `ui` or `direct` (default `email`). A list of modes (`email,ui` or a JSON array such as `["email","ui"]`), a value that is not a string, an unknown value, an empty one or one with spaces is `400 invalid_delivery_mode`; before, a comma-separated list was accepted and other values were `400 BAD_REQUEST`. The bootstrap issuance still takes only `email` or `ui`. Deploy with the `eudistack-mfe-credential-manager` that sends a single mode.
- **EUD-268 — One delivery flow, answered with `200` or a problem.** The issuance runs the requested mode only: the hybrid issuance (`direct` plus a wallet mode) and the per-mode isolation are gone. A successful issuance is always `200` with `Location` and one `responses` entry; `207 Multi-Status`, the empty `202`, the `500` with a per-channel envelope and `responses[].error` no longer exist. A bounced offer email is a failed delivery, not a failed mode next to a delivered one.
- **EUD-268 — A failed delivery is an `application/problem+json` error.** `503` with `Retry-After` when a dependency did not answer: `signing_failed`, `status_list_unavailable`, `wallet_delivery_timeout` (the email/ui flow exceeded `issuance.hybrid-wallet-timeout-seconds`, which keeps its name); `500` otherwise: `persistence_failed`, `delivery_failed` (a bounced email or a failed credential offer). The `detail` is fixed and the `instance` is the request path; the cause is only logged. `Retry-After` is `issuance.delivery-retry-after-seconds` (`ISSUANCE_DELIVERY_RETRY_AFTER_SECONDS`, default `5`); the issuer does not retry by itself.
- **EUD-268 — A type not enabled in the tenant is `400 unsupported_credential_type`**, like an unknown type, checked before the payload schema and the permission (EUD-254 §3). It was `403 insufficient_permission` with `reason: credential_type_not_enabled`, from the decision point, which now decides powers only: the reason code `credential_type_not_enabled` is removed (deploy with the matching `eudistack-mfe-credential-manager`) and the case is no longer traced as `authorization.deny`. The bootstrap issuance keeps its `409 credential_configuration_not_enabled`.
- **EUD-268 — `grant_type` takes its two values only**: `authorization_code` or `urn:ietf:params:oauth:grant-type:pre-authorized_code`. Any other value, also one that is not a string, is `400 invalid_grant_type`, checked after the delivery mode; it was a `400 BAD_REQUEST`. With `direct`, a valid value is ignored.
- **EUD-268 — `holder_key` is the public JWK itself** (`{"kty": "EC", "crv": "P-256", "x": ..., "y": ...}`), as in the contract (EUD-254 design AD-7). The `{"jwk": {...}}` envelope is no longer accepted: it is `400 invalid_holder_key`, like a key that is not an EC P-256 public JWK. The stored `holder_cnf` of the issuance and the `cnf` of the attestation keep their form, so processes stored before are redeemed as before. Deploy with the matching `eudistack-mfe-credential-manager`.
- **EUD-268 — The draft of a failed `email` / `ui` delivery is withdrawn.** When the offer cannot be created, its email bounces or it does not complete in time, the stored draft passes to `WITHDRAWN` in the same request, with its `IssuanceWithdrawn` event (EUD-254 design AD-4); it was left in `DRAFT` until the automatic withdrawal. A retry no longer piles up pending drafts, and an offer email that still goes out after a `503 wallet_delivery_timeout` points to a withdrawn process, which cannot be redeemed. A failed withdrawal never hides the delivery error. `issuance.hybrid-wallet-timeout-seconds` now bounds the offer step, after the draft is stored.
- **EUD-268 — The delivery value is checked with the form of the request**, before the type, the payload schema and the permission (EUD-254 design §2, step 5): a list of modes with a payload that breaks its schema is `400 invalid_delivery_mode`, no longer `payload_validation_error`. Whether the mode is admitted for the type is still checked after the permission (`409 delivery_mode_not_eligible`).

### Added (EUD-268)

- **EUD-268 — Requested validity.** The payload's `validFrom` / `validUntil` (ISO 8601 date-times) are applied when the tenant's catalog entry has `requester_can_set_dates`: the start defaults to now and the end to the start plus `default_days`. An end not after the start, a duration above `max_days` (or `default_days` without it), or a date that is not ISO 8601 is `400 invalid_validity`, checked after `grant_type`. Otherwise they are ignored, as before. They are taken out of the payload before the schema validation. This replaces the EUD-266 behaviour of always ignoring them.
- **EUD-268 — `400 unknown_organization` in a simple tenant** (EUD-254 AC-18). A simple tenant has one organization, its `admin_organization_id`: an `organization` other than it, indicated by whoever holds the permission to issue for another organization, is rejected and nothing is created. A tenant whose type is not recorded, or the platform tenant, is held to the same rule; a tenant without `admin_organization_id` fails. A multi-organization tenant has no record of its organizations yet (TDG-25) and still accepts any one.
- **EUD-268 — The refusals of the contract leave their audit event**: an invalid delivery mode, grant, validity or holder key, or an unknown organization, stage `IssuanceAttemptFailed` with `InvalidRequestData` (EUD-244 catalogue 2.2.0), like a payload that breaks its schema.
- **EUD-268 — `violations` in every `400 BAD_REQUEST` on a request body.** Each invalid field is named as in the JSON (`credential_configuration_id`, not the Java name); a field of the wrong type or a body that cannot be read names the field with `is missing or has an invalid format`. The `detail` is fixed and the rejected values are never echoed.

### Fixed (EUD-268)

- **EUD-268 — A direct issuer that cannot be bound is `503 signing_failed`.** The issuer of a direct attestation is read from the signing configuration and its certificate before the status list entry is reserved; a failure there (an own key whose certificate cannot be read) was the generic `500`. It is now `signing_failed` with `Retry-After`, like a failed signature.
- **EUD-268 — A failed audit write is `persistence_failed`.** The process and its audit events commit together (EUD-244); when the outbox insert fails, the issuance is answered `500 persistence_failed`, like a failed save.

### Removed (EUD-268)

- **EUD-268 — `MissingIdTokenHeaderException` and its `MISSING_HEADER` error type**, which nothing threw since EUD-272 stopped requiring `X-Id-Token`.

### Added (EUD-295)

- **EUD-295 — `POST /api/v1/issuances/{id}/credential-offer` renews the credential offer of a draft issuance** (`renewCredentialOffer` of the issuance API contract, EUD-254). It creates a new offer with the issuance's grant and delivers it with a single mode: `ui` (returns the new `credential_offer_uri`) if the issuance stored it, otherwise `email` (re-sent to the holder). The response is the `responses` envelope with one entry. Allowed to whoever may issue the stored issuance again, decided by the decision point of EUD-272 (`authorizeReissue`) with the actions of issuing it, on the organization stored with the issuance: `E1`, or `E6` for a product certification (`gx:LabelCredential`, renewed with `Certification · Attest` alone); `E2` for another organization of the tenant (tenant administrator, and the platform administrator acting as one); the grant rule (`E3`, `E4`, `E5`, `E9`) of every power the issuance's content carries; and the type enabled in the tenant. Who may issue but has no scope on the issuance (an organization administrator on another organization's) finds it as not found, decided before its type or content is read, so the answer is the same whatever the issuance holds; within scope, an issuance whose type or content cannot be read — also a mandate read with a profile whose strategy is now `direct` — is denied (fail closed), and so is one carrying a power whose field and `tmf_` alias differ (stored before EUD-272: it could not be issued today), once its scope is decided; from the `platform` tenant it is read-only. Errors are `application/problem+json`: `400 BAD_REQUEST` (id not a UUID), `403 tenant_mismatch` / `insufficient_permission` (who may not issue anything, whether or not the issuance exists; within scope, what the issuance grants), `404 issuance_not_found` (nonexistent or out of scope, same answer), `409 offer_not_renewable` (not `DRAFT`, or `direct`), `503 wallet_delivery_timeout` with `Retry-After` (nothing changed). Other endpoints keep their error responses.
- **EUD-295 — The outcome of a renewal is audited** (`conv-quality-security-gates` §3.4): `credential.offer.renewed` (with the mode), `credential.offer.renew.failed` (`invalid_issuance_id`, `issuance_not_found`, `permission_denied`, `offer_not_renewable`, `content_not_decidable`, `delivery_failed`) and `credential.offer.renew.cancelled`, with the issuance (`resourceId`, `<malformed>` for an id that is not a UUID) and the caller's organization. The caller is identified like in the decision trace (its attestation, or the token's `jti`), never by its email. The permission is traced by the decision point (`authorization.permit` / `authorization.deny`, with its reason, marked `reissue`); a denial is also audited as `permission_denied`, with the issuance the decision point does not see when the caller may not issue anything. A failure of the audit channel never fails the renewal.

### Changed (EUD-295)

- **EUD-295 — A new credential offer voids the previous one of the same issuance**, with its pre-authorized code or `issuer_state`: the previous offer answers `410` like a used one and its grant no longer gets a token. Only once the new offer reached the holder; an offer that reached nobody is voided itself and the previous one keeps working. Applies to the renewal endpoint and to the refresh from the email link (`POST /credential-offer/refresh/{token}`), whose contract is otherwise unchanged. The index of the current offer lives in memory, like the offers.
- **EUD-295 — The `429` of the rate limit carries a body on every route**: `application/problem+json` with `type` `rate_limited` and `Retry-After`. It had no body before; it is the same body as the `429` of the volume limits of EUD-269. Which requests are counted, and the limit, do not change.
- **EUD-295 — A new credential offer whose delivery is cancelled is voided**: when the client goes away before the new offer becomes the current one, the offer and its grant are voided and the previous offer stays the current one.
- **EUD-295 — The `429` of the rate limit sets `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`**: it is written before Spring Security's header writer runs.

### Changed (EUD-342)

- **EUD-342 — DoctorID profile in step with platform-dev**: `doctorid.sd.1.profile.json` (in `dev-tools/credentials/profiles` and in the test catalogue) now lists `givenName`, `familyName` and `medical_board` in `access_token_embed`, as the profile in `eudistack-platform-dev/dev-tools/schemas` does: the Verifier puts them in the Access Token, as the OIDC IdP guide says. The Issuer does not read `access_token_embed`, so issuance does not change.

### Added (EUD-244, version 3.14.0)

- **EUD-244 — Audit events (catalogue 2.2.0)**: the Issuer states what happened through the `AuditTrailPort` and, when `auditoria.publisher.enabled=true`, hands it to the transactional audit outbox of `auditoria-spring-boot-starter`, which delivers it to the Audit API (`auditoria.dispatcher.enabled`). Both switches are off by default and the Issuer behaves as before. Covered: issuance requests and refusals, credential offers, the holder's token and credential exchange, wallet notifications, signing, status-list entries and publication, revocation, withdrawal and archiving, issuance queries, credential catalogue changes and calls to third parties.
- **EUD-244 — Audit context**: the tenant, the actor (person, system or holder of the issuance named by the access token) and the organization are read from the request; the bootstrap issuance and the holder's steps without a bearer open their own context.
- **EUD-244 — Actor and holder of the events**: the actor of a person's events is read from the verified access token and never from the authentication principal, which comes from an unverified `X-ID-Token`; the holder's document is read from the credential data set. Revocation events commit with the status list and the process (EUD-271).

- **EUD-244 — Authorization decisions and direct requests**: every decision of `PowerAuthorizationService` (allowed or denied by powers) leaves an `AuthorizationDecision`, and the direct issuance, whose process is created already delivered, leaves its `IssuanceRequested` together with `IssuanceCompleted`. `IssuanceCompleted` is always reported: what the Issuer cannot learn (the provider, or the certificate of a signature that is not a JWS) is left out of the event and logged. A wallet notification only leaves a `Revocation` when it revokes. `SignatureRequested` states the real modality (`Qtsp` or `OwnKey`).
- **EUD-244 — Audit API token as a machine**: with `auditoria.dispatcher.enabled=true` the Issuer asks the Verifier for its own token (`client_credentials` with its machine attestation), instead of holding a bearer. It needs `AUDIT_M2M_TOKEN_URL` (https; plain http only on localhost or with `auditoria.client.allow-insecure-http=true`), `AUDIT_M2M_TENANT`, `AUDIT_M2M_CLIENT_ID`, `AUDIT_M2M_CREDENTIAL`, `AUDIT_M2M_PRIVATE_KEY` and `AUDIT_M2M_ASSERTION_AUDIENCE`, and does not start without them. The token has the audience of the Verifier (PA-03).

- **EUD-244 — Detail read across tenants**: when a platform administrator reads a process of another tenant, `IssuanceDetailAccessed` (with the holder in clear) is staged once, under the tenant that owns the process, with the administrator as the actor. It was staged under `platform`, so the owner of the data did not see who read it.

### Added (EUD-269, version 3.14.0)

- **EUD-269 — Idempotency of `POST /api/v1/issuances` shared by every instance for 24 hours** (FR-08 of EUD-254): the `X-Idempotency-Key` is kept in the tenant's database (`api_idempotency_record`, migration V19) instead of an in-memory cache of one hour. The same key with the same body gets the same successful response (status, `Content-Type`, `Location` and body) without creating another issuance process, whichever instance serves it and after a restart; the same key with another body is answered `422 idempotency_key_reused`, and while a request with the key is in progress `409 idempotency_in_progress`, both `application/problem+json`. Error responses are not kept: the key is freed and a retry is processed again (AC-03 of the EUD-254 PRD). When the client goes away mid-request the key is not freed, since whether the process was created is unknown: a retry is answered `409` until the lease ends. The body is compared by an HMAC of its canonical JSON (members sorted, whitespace ignored). The kept response is encrypted (AES-256-GCM) with a key derived from the `X-Idempotency-Key`, the caller and the idempotency secret, neither of which is stored, so a signed attestation delivered `direct` is not readable from the database alone; its status, `Content-Type` and `Location`, kept in clear, are authenticated with it. The key is scoped to its caller (each person, and each system on its own, by the id of its attestation or its `sub`, never an email) within the tenant of its token, and stored only as an HMAC; a token issued for another tenant than `X-Tenant` never reaches the kept responses or the counters of that tenant (the decision point answers `403 tenant_mismatch`). A key from a caller the token does not name, or longer than 255 characters, is `400 BAD_REQUEST`. The key is also matched on paths with matrix variables (`;x=y`). A request holds its key for a lease of 2 minutes that it renews every minute while it runs: only when the renewal stops (its instance stopped or the client went away) may a retry with the same body take the key over after the lease. The successful response is stored before it is sent, so a retry never sees its own completed request as in progress.
- **EUD-269 — Volume limits per person and per organization, shared by every instance**: the issuance (`POST /api/v1/issuances`, and the renewal of its credential offer), revocation (`POST /api/v1/issuances/{id}/revocation`, `PATCH /api/v1/issuances/{id}`, the deprecated `POST /w3c/v1/credentials/status/revoke`) and query APIs (search by identifier, list and detail) count every request of an authenticated requester in the tenant's database (`api_volume_counter`, migration V19), per second over exactly the last minute (the current second, the 59 before it and the part of the outgoing second still inside the window, so a steady flow at the limit is never rejected): per person 30 for issuance, revocation, list and detail and 10 for the search; for the systems of one organization together 300 and 60 (FR-09 of EUD-254, FR-07 of EUD-247, §5 of EUD-255). A system is a token of a LEAR machine attestation (`credential_type` `learcredential.machine.*` or `LEARCredentialMachine`, the rule of the authorization by powers); every other token is a person, counted by a pseudonym scoped to the tenant (never the email). Only a token issued for the tenant of the request is counted, and its counter key is an HMAC with the idempotency secret. Over the limit the request is answered `429 rate_limited` in `application/problem+json` with `Retry-After` (the seconds until one more request fits), before any other check; a rejected request is taken back from the count, and each instance remembers the counter over its limit until its `Retry-After`, answering `429` without touching the database meanwhile; the rejection stands even if the request cannot be taken back from the count. Support raises the limit of the systems of one organization without a redeploy, with the tenant configuration `issuer.volume_limit.<issuance|revocation|search|read>.<organizationIdentifier>` (effective within one minute, or five when an existing value changes; a counter already rejected keeps its `429` until its `Retry-After` on top of that, at most one more minute). Only the limit of the systems is raised; the per-person limit is not. If the counters cannot be read, the request goes on and the failure is logged. Rejections are counted in the metric `api.volume_limit.rejections` (operation and requester kind, never who).
- **EUD-269 — Purge of expired idempotency keys and past volume counters** every 10 minutes in every tenant (`issuer.api.request-control-cleanup-cron`).

### Changed (EUD-269)

- **EUD-269 — The per-address limit no longer applies to the issuance, revocation and query APIs** (`/api/v1/issuances/**`), which have the limit of their requester; there it counts every request the limit of its requester did not count, whatever its status: without a verified token (a 401, but also a 5xx when the token could not be checked), with a valid token that has no requester (another tenant in `X-Tenant`, a token that names no organization) and on a route with no operation (e.g. `PUT` or `DELETE /api/v1/issuances/{id}`), so no mutating request of those routes goes without a limit. An address over that limit still lets through a credential already counted by its requester on the instance for the same tenant and operation, so a flood that names another client's address in `X-Forwarded-For` does not lock that client out. Every other mutating route keeps it (100 per minute and address), among them the public OID4VCI routes.
- **EUD-269 — Idempotency kept in the tenant's database instead of per instance**: the in-memory cache of EUD-277 (one hour, a duplicate waits up to `issuer.api.idempotency-wait-timeout` for the first request) is replaced by the shared store above; a duplicate that arrives while the first is in progress is answered `409 idempotency_in_progress` with `Retry-After: 1` straight away, whichever instance holds the key. The body limit (`413 payload_too_large`) and the `Location` replay of EUD-277 are kept. `TenantDomainWebFilter` now has an explicit order (0), so the filters that read the tenant's schema run after it.
- **EUD-269 — `issuer.api.idempotency-ttl-seconds` and `issuer.api.idempotency-wait-timeout` are replaced** by `issuer.api.idempotency.retention` (24h) and `issuer.api.idempotency.lease` (2m).
- **EUD-269 — New required secret `ISSUER_IDEMPOTENCY_SECRET`** (`issuer.api.idempotency.secret`, at least 32 bytes, the same on every instance, from the secrets manager): the issuer does not start without it. The idempotency keys, body digests, response keys and volume counter keys are derived from it with HKDF-SHA256, one key per purpose; no other key is reused. Each kept response carries the id of its secret (`ISSUER_IDEMPOTENCY_SECRET_ID`, 1 by default); to rotate it, set the old one as `ISSUER_IDEMPOTENCY_PREVIOUS_SECRET` with its `ISSUER_IDEMPOTENCY_PREVIOUS_SECRET_ID` for the 24 hours of the retention, and the keys kept with it are still found.

### Added (EUD-277)

- **EUD-277 — `Location` on issuance creation.** `POST /api/v1/issuances` answers `200` and `207` with `Location: <public issuer URL>/api/v1/issuances/<id>` of the created process (absolute, because the API lives under `/issuer` and a relative reference would resolve without it). In a hybrid issuance (`direct` plus `ui` or `email`) it points to the OID4VCI process when that leg succeeded, and to the direct one otherwise. No `Location` on errors nor on the empty `202`. The JSON body does not change.

### Fixed (EUD-277)

- **EUD-277 — Idempotency of `POST /api/v1/issuances` never applied.** `IdempotencyFilter` compared the full request path (`/issuer/api/v1/issuances`, with the `spring.webflux.base-path`) with `/api/v1/issuances`, so it never acted and two requests with the same `X-Idempotency-Key` created two processes. It now compares the path within the application and acts only on `POST`; a repeated key replays the cached status, body and `Location`.
  - The cache entry is now scoped to tenant, organization and the caller's own subject (`sub`, or `client_id`) read from the authenticated SecurityContext, and stores a SHA-256 of the request body: the same key with a different body answers `422` (`idempotency_key_reused`) instead of replaying. A concurrent duplicate waits for the first request and gets the same response and `Location`; if the first does not end in a 2xx the waiter goes through the chain, and after `issuer.api.idempotency-wait-timeout` (default `30s`) it answers `409` (`idempotency_in_progress`, `Retry-After: 1`). The idempotency key is no longer logged, only the first 8 hex characters of its SHA-256.
  - The idempotency filter reads the body up to `issuer.api.max-payload-size` (the same limit as `PayloadSizeLimitFilter`) and answers `413` as `application/problem+json` (`payload_too_large`) beyond it, also for bodies without `Content-Length`. The total wait of a duplicate never exceeds `issuer.api.idempotency-wait-timeout`, even when it goes through the chain again.

### Added (EUD-289, version 3.13.0)

- **EUD-289 — Pure crypto utilities for own-key signing**: ES256 signature verification against a certificate and certificate predicates (supported curve, validity window, end-entity, key usage, chain linkage).
- **EUD-289 — KMS signing port and adapter**: `KmsSigningPort` (digest-only ECDSA_SHA_256 `Sign`) with an AWS KMS async-client adapter, its own Reactor retry policy (3 retries with a growing backoff from 200 ms on throttling, service errors and timeouts, 10 s per attempt and a 45 s deadline for the whole operation, all fixed like those of the QTSP flow; none on disabled, invalid-state or access-denied keys; an operation cut by the deadline fails with `PROVIDER_UNAVAILABLE` and is not retried) and a classified failure reason. The KMS client is created by the first own-key signature (usually the startup self-test), not at startup: region and credentials come from the SDK default chain (on ECS, `AWS_REGION` and the runtime role), so an issuer without a region still starts, and an own-key signature then fails with `PROVIDER_UNAVAILABLE` and `KMS client could not be created: <type of the cause>` is logged once. Building the client is bounded by the 10 s attempt timeout and is tried again by the next signature; since KMS was not reached, it neither reloads the tenant's configuration nor sends a revocation instruction to the DLQ. `issuer.signing.kms.endpoint` is only for emulators such as LocalStack. A KMS failure is kept as the cause with its type, AWS error code and stack trace but without its message, which carries the key ARN (account and region), so it does not reach logs that print the cause chain.
- **EUD-289 — Tenant migration V18 for `tenant_signing_config`**: adds the signing modality (`qtsp` / `own_key`) and the status (`active` / `withdrawn`), with their CHECK constraints: a QTSP row needs `provider_specific_config`, and `provider = 'aws-kms'` is reserved to own-key rows. Older rows without `provider_specific_config`, left by V5 when it dropped the `remote_*` columns, are deleted; a newest row without it makes the migration fail. The newest existing row stays `qtsp`/`active` and the other older rows are marked `withdrawn`; a partial unique index enforces a single active row. The key and the certificate of an own-key configuration are not stored in the database.
- **EUD-289 — Classified failure reason on every signing error**: `SigningException` now carries a `SigningFailureReason` (default `OTHER`; `KmsSigningException` stores it in the base class) and `SigningFailureReasons.of(Throwable)` reads it through the cause chain. QTSP-path failures are classified coarsely (`PROVIDER_UNAVAILABLE` for transient failures) and a missing tenant configuration is `NO_CONFIGURATION`. HTTP responses do not change and `SigningResult` is unchanged: a signing error reaches the caller as it is (a QTSP that does not answer is still a `RemoteSignatureException` and a 502), and only the audit trail reads a transient failure without a reason as `PROVIDER_UNAVAILABLE`. The revocation-instruction listener sends a message whose signing failed with `NO_CONFIGURATION`, `KEY_UNUSABLE`, `UNSUPPORTED_ALGORITHM`, `CERTIFICATE_INVALID` or `INVALID_RESPONSE` straight to the DLQ, without retrying it (EUD-251 design §9.4); `PROVIDER_UNAVAILABLE` and unclassified failures stay retryable.
- **EUD-289 — The signing configuration service reads the active row with its modality**: `TenantSigningConfigService.getActiveSigningConfig()` returns the `status = 'active'` row as a QTSP configuration (identical to before) or, for an `own_key` row, the own-key configuration built from the certificate of the tenant (see the entry on own-key certificates from S3). Withdrawn rows are ignored. The configuration cache keeps its fixed 5 min TTL, as the EUD-251 design (AD-5) retains it.
- **EUD-289 — Issuer identity from the certificate for own-key tenants**: `IssuerFactory` builds the `DetailedIssuer` of an own-key tenant from the leaf of its certificate (`did:elsi:<organizationIdentifier>`, organization, country, common name, certificate serial in uppercase hexadecimal, as the QTSP path reports it), without calling any QTSP or retrying. The `organizationIdentifier` is read only from the subject of the leaf, never from its issuer nor from another certificate of the chain: a leaf without it fails with `OrganizationIdentifierNotFoundException`, and a leaf whose subject holds more than one is rejected (`CERTIFICATE_INVALID`, check `duplicated_organization_identifier`). It is read wherever it is in the subject, also inside a multi-valued RDN, where before it was only found if it sorted first. The QTSP path is unchanged.
- **EUD-289 — Signing with the tenant's own key in KMS**: a tenant whose active modality is `own_key` now signs its JAdES credentials with its key in KMS (`AwsKmsSigningProvider`, the provider of the `own_key` modality; `DelegatingSigningProviderImpl` passes it the own-key configuration in `SigningRequest.ownKey`; QTSP tenants are unchanged). The JWS header (`alg` ES256, `typ`, `x5c` = the chain of the tenant's certificate, `sigT` for JAdES B-T) is built from that certificate, the SHA-256 digest is signed by `KmsSigningPort` with the key of its alias and the signature is verified against the leaf certificate before it is returned: a signature that does not verify fails with `INVALID_RESPONSE` and nothing is returned. An expired, not-yet-valid or non-P-256 certificate, a CA certificate, a key usage that allows neither `digitalSignature` nor `nonRepudiation`, or a chain that does not link (each certificate issued by the next one, a CA valid now) fails with `CERTIFICATE_INVALID` without calling KMS; COSE fails with `UNSUPPORTED_ALGORITHM`; if the KMS client cannot be created (no region) an own-key tenant fails with `PROVIDER_UNAVAILABLE`. No user token is used. Chain trust validation is not performed yet (EUD-264). When an own key fails with `KEY_UNUSABLE` (for example disabled in KMS by infra), the issuer discards its cached configuration of that tenant, reads it and its certificate again and signs once more: with the key of the certificate published now, or failing with `NO_CONFIGURATION` if there is none (`TenantSigningConfigService.reloadActiveSigningConfig()`). An own-key signature is never logged as a qualified seal, even when its certificate declares QCP-l-qscd: KMS is not a QSCD, so it is at most an advanced seal (EUD-251 PRD §1); the certificate's own qualification is still recorded in the audit trail.
- **EUD-289 — Startup signing self-test for own-key tenants**: once the application is ready, the Issuer signs a fixed probe for every active own-key tenant through the KMS provider (verified against its certificate) and logs `own-key signing self-test failed tenant=<t> reason=<reason>` as a warning when it fails. It runs asynchronously on a bounded scheduler with a per-tenant timeout and swallows every error, so it never prevents or delays startup; QTSP tenants are skipped and no QTSP is called. The per-tenant timeout is the worst case of a KMS signing call with all its retries, capped by the KMS deadline, plus 5 s: 50 s. A probe that times out is reported as `PROVIDER_UNAVAILABLE`. A tenant without an active signing configuration, of either modality, is logged as `signing self-test: no active signing configuration tenant=<t>` and recorded as a `signing.self_test` failure with `NO_CONFIGURATION`. An own-key certificate that expires within 30 days is logged as `own-key signing certificate expires soon tenant=<t> notAfter=<date> daysLeft=<n>`.
- **EUD-289 — Audit trail of signing attempts**: every signing attempt, for both modalities, is recorded at `DelegatingSigningProviderImpl` through `AuditService` (`signing.attempt`; the startup self-test records `signing.self_test`) with tenant, object (`<type>/<typ>`), issuance id when present, modality (`qtsp` / `own_key`), provider (QTSP provider name or `aws-kms`), outcome, reason (the `SigningFailureReason`, so an invalid KMS signature appears as `INVALID_RESPONSE`) and duration in ms. Own-key attempts also record their certificate (EUD-251 FR-14, AC-20): `certificateCheck`, the local check that failed (`expired`, `not_yet_valid`, `not_p256`, `ca_certificate`, `signing_not_allowed`, `chain_invalid`, `unparsable`, `no_organization_identifier`, `duplicated_organization_identifier`, `organization_mismatch`, `non_positive_serial_number`; carried by `CertificateCheckException`) or `passed` on success; `certificateQualified`, whether the certificate is a qualified seal; and `trustValidation`, which reads `not_performed` until EUD-264 validates the chain against the trust lists. A check that fails while the configuration is loaded is recorded too, with modality `unknown`; the failure reasons are unchanged. QTSP attempts carry none of these fields. Payload, JWS, tokens, e-mail, KMS key reference and secrets are never recorded, and a failing audit channel never breaks signing. The Issuer does not audit the key and certificate lifecycle (creation, replacement, withdrawal), done by infra, nor changes of modality in `tenant_signing_config`: those operations are performed outside it.
- **EUD-289 — Size of the signed content in the application log**: every signing attempt, of either modality, logs `Signing attempt tenant=<t> modality=<m> object=<type>/<typ> payloadBytes=<n>` at `INFO`, where `payloadBytes` is the UTF-8 size of the content handed to the signer; the content itself is never logged. It is a log line and not a detail of the `signing.attempt` audit event because the `SignatureRequested` event of the EUD-244 catalogue, which will replace it, has no field for the size.
- **EUD-289 — KMS key reference masked in application logs**: the KMS error, retry and invalid-signature log lines write only the resource part of the key ARN (`key/<id>` or `alias/<name>`), without the AWS account and region. The KMS error line also writes the AWS error code of the failure (`error=AccessDeniedException`, `error=DisabledException`…, `n/a` for failures raised by the Issuer itself), never its message, so a `PROVIDER_UNAVAILABLE` tells a denied access (`AccessDeniedException`, not retried within the call and without reloading the configuration: it is the role, not the key) apart from a timeout.
- **EUD-289 — One signing configuration per issuance and per status list signature**: the issuer data written into a credential or a status list and its signature now always come from the same signing configuration. The direct issuance, the OID4VCI credential endpoint and the status list signing run within `SigningConfigScope`: the first read of the tenant's configuration is kept for the rest of the request. When an own key replaced in the meantime fails with `KEY_UNUSABLE`, the reload does not sign a payload built with the old certificate: the work runs once more, from the first read, with the new configuration. Outside a scope (startup self-test) the reload still signs directly.
- **EUD-289 — Signing providers registered by modality**: `SigningProviderResolver` keeps one provider per signing modality (`qtsp`, `own_key`; EUD-251 design AD-3) instead of one per CSC operation, and the application context does not start if a modality has no provider or has two. `CscQtspSigningProvider` is the provider of the QTSP modality: it reads the CSC operation of the configuration (`signingOperation`) and hands the request to `CscSignHashSigningProvider` or `CscSignDocSigningProvider`, which are no longer `SigningProvider`s and keep their own retries and verification, so QTSP signing does not change. `CscSignType` is replaced by `CscSigningOperation`, which only the QTSP provider reads. `SigningProvider` has `modality()` and `sign(request)`.
- **EUD-289 — Own-key certificates from S3**: the certificate of an own-key tenant is not stored in the database: infra publishes it, and the Issuer reads it from S3 when the configuration is loaded (and again after the cache TTL or when the key turns out to be unusable). `issuer.signing.certificates.arn` (`S3_CERTIFICATE_ARN`, the S3 ARN of the bucket or of a prefix of it as infra provisions it, `arn:aws:s3:::<bucket>[/<prefix>]`) names where: the certificate of a tenant is the object `<prefix>/<tenant>/latest/cert.pem`, with the tenant id without environment suffix, a PEM chain from the leaf to the last intermediate CA. `issuer.signing.certificates.endpoint` is only for emulators; the region comes from the SDK default chain and a read times out after 10 s; without `issuer.signing.certificates.arn` (unset or empty) the Issuer reads no certificate and an own-key tenant fails with `NO_CONFIGURATION`. The value is checked as an S3 ARN, and its prefix may not hold `*` or `?` (an IAM resource pattern is not a location); it is never evaluated as an expression. With the ARN set, the S3 client is built at startup, so a missing region stops the Issuer at once, unlike the KMS client. The `organizationIdentifier` of the subject of the leaf must be the tenant's `admin_organization_id`; otherwise the configuration is `NO_CONFIGURATION` and `CERTIFICATE_TENANT_MISMATCH tenant=<t> expected=<id> certificate=<id>` is logged as an error. A missing certificate (404) is `NO_CONFIGURATION` (`OWN_KEY_CERTIFICATE_MISSING`); a 403 of S3 is `PROVIDER_UNAVAILABLE`, since it may be a denied `GetObject` or a wrong ARN as well as a missing object without `s3:ListBucket`; a chain that cannot be parsed, a leaf without `organizationIdentifier` in its subject or with a key that is not P-256 is `CERTIFICATE_INVALID` (the curves an own key may use are the values of `SigningCurve`, only P-256 for now; a curve is recognised by its exact domain parameters, not by its size, so secp256k1 or brainpoolP256r1 are rejected too); any other failure of S3 is `PROVIDER_UNAVAILABLE`. The KMS key is signed with by its alias, `alias/<serial number of the leaf in uppercase hexadecimal, without leading zeros>`, as agreed with infra (EUD-251 design AD-19); a leaf whose serial number is zero or negative is `CERTIFICATE_INVALID` (check `non_positive_serial_number`). A certificate renewed with the same key has another serial number, so infra names the key again before it publishes the certificate. The runtime role needs `s3:GetObject` on the prefix (and `kms:Decrypt` on the bucket key if the bucket uses SSE-KMS), `s3:ListBucket` on the bucket (it may be limited to the prefix with the `s3:prefix` condition; without it a missing certificate answers 403 and is retried as `PROVIDER_UNAVAILABLE` instead of being `NO_CONFIGURATION`) and `kms:Sign` on the own keys: IAM does not accept an alias as the resource of `kms:Sign`, so the statement is on `key/*` (with `kms:SigningAlgorithm` = `ECDSA_SHA_256` and `kms:MessageType` = `DIGEST`); it is not restricted to the own keys, since the aliases share no prefix of their own and the Issuer reads no tag of the key. `kms:GetPublicKey` and `kms:ListResourceTags` are not needed.

### Added (EUD-266)

- **EUD-266 — Attestation catalogue API `/api/v1/attestation-catalog`**, following the EUD-169 contract (`annex/openapi.yaml`): list (`GET`, optional `?enabled=`), create (`POST`, `201` with a relative `Location` that includes the `/issuer` context path, and an `ETag`), get (`GET /{id}`), replace the configuration (`PUT /{id}`) and enable or disable (`PATCH /{id}`). `PUT` and `PATCH` require `If-Match` with the entry's strong `ETag` (its version): missing or `*` gives `428 precondition_required`, a stale or weak tag gives `412 precondition_failed`, and a list of tags matches when any of them does. A `PUT` or `PATCH` that changes nothing writes nothing and keeps the `ETag`. This `PATCH` is the one the contract defines; it is not the catalog `PATCH` withdrawn in EUD-169.
- **EUD-266 — Per-entry configuration in `tenant_credential_profile`** (`V15`): schema URI (unique per tenant), validity (`default_days`, `requester_can_set_dates`, `max_days`), subject (claim paths and separator), search identifiers (name and claim path, JSONB) and an optimistic-locking `version`. `V15` also lets a disabled entry hold an empty delivery-mode list and enforces in the database that an enabled one has at least one mode. `V16` widens `subject_separator` to `TEXT`.
- **EUD-266 — Validity and subject migrated to each entry**: a start-up runner (`TenantCatalogConfigBackfill`) fills every tenant's existing rows from the credential type files (`validity_days`, `subject_extraction` as claim paths, and the schema's delivery modes), idempotently. A row seeded later with only its `credential_configuration_id` is filled the first time it is read.
- **EUD-266 — Configuration validated against the schema**, answered as `application/problem+json` with `instance` set to the request path: `BAD_REQUEST` (with `violations`, also for an unreadable or missing body and for values of the wrong JSON type), `unknown_schema`, `unsupported_binding_type`, `field_not_in_schema`, `invalid_validity`, `no_delivery_mode`, `catalog_entry_not_found` (404) and `catalog_entry_already_exists` (409). One `type` per response, in that order.
- **EUD-266 — Attribute paths of the legacy W3C types**: `learcredential.employee.w3c.2/3` and `learcredential.machine.w3c.1/2` describe the credential under a top-level `vc` instead of `properties`, and their `credentialSubject` is read from there. Without it their entries had no attributes, so the subject the backfill stores was rejected as `field_not_in_schema`.
- **EUD-266 — Audit event per catalog entry change** (`CatalogEntryChanged`, after EUD-244's event catalogue): `operation` (`Create`, `Update`, `Enable`, `Disable`), `credential_configuration_id`, and `changes` (old and new value) on `Update`; nothing else goes in the details. The organization is recorded next to the person (`organization=` in the line, `audit.organization` in the MDC), as the canonical `organization` of EUD-244's audit record; `AuditService` gains `auditSuccess`/`auditFailure` overloads that carry it, and the other events are unchanged. Rejected writes are audited too, with reason `PolicyDenied` or `InvalidConfiguration`. The actor is the person in the token; the audit log masks e-mail addresses, so until the issuer sends events to the audit API the organization is what identifies the author in the logs.
- **EUD-266 — Two optional members in the credential type files**, until the Attestation Registry exists: `schema_uri`, the URI an entry is created with (a type without it is reachable through `https://registry.eudistack.net/schemas/<credential_configuration_id>`, which is returned but never stored), and `binding_type` (`key`, `none`, `claim`, `biometric`; when absent it is `key` if the type declares a binding method or `cnf_required`, otherwise `none`). Only `key` and `none` can be configured.

### Changed (EUD-266)

- **EUD-266 — Issuance takes the validity and the subject from the tenant's catalog entry** instead of the credential type file. The subject is resolved with the entry's claim paths against the credential built before signing and joined with its separator; `gx:LabelCredential` keeps cutting the DID at its last `:`. Until an entry is filled, the type file is used as before.
- **EUD-266 — The payload's `validFrom` / `validUntil` are always ignored at issuance**: the credential is valid from now for the entry's `default_days`, as the EUD-254 contract states for today. Before, they were used for a type with `validity_days: 0`. `requester_can_set_dates` and `max_days` are stored and returned, but not applied until EUD-254 validates requester dates.
- **EUD-266 — Every credential type file must declare `validity_days` of at least 1**; otherwise the issuer does not start and the error names the file. Every type file deployed today already does.
- **EUD-266 — Who can change the catalog**: action `K2` of the EUD-272 action matrix, decided by `PowerAuthorizationService` and traced as `authorization.permit` / `authorization.deny`: the tenant administrator (`organization · <tenant> · Onboarding · Execute`, whatever organization holds it) or the platform administrator acting as one, never from the `platform` tenant, which only reads. An organization administrator (the `domain`-type power) cannot change it (EUD-253 AC-06). Every denial is `403 insufficient_permission`, and a token of another tenant `403 tenant_mismatch`. Authorization is checked before the request body is read, so a caller without permission gets `403 insufficient_permission` even with a malformed body. Reads keep the roles of the legacy route.
- **EUD-266 — `/api/v1/backoffice/credential-catalog` is deprecated** in favour of `/api/v1/attestation-catalog`: its responses carry `Deprecation: @1792368000` (RFC 9745) and `Link: </issuer/api/v1/attestation-catalog>; rel="successor-version"`. Its `PUT` now disables the types left out of the list instead of deleting their rows, so re-enabling a type keeps its configuration and delivery modes. Its errors are `application/problem+json`; a denied write is `403 insufficient_permission` (was `type: FORBIDDEN`), and a delivery mode above the schema ceiling is `400 BAD_REQUEST` with a violation (was `409 delivery_mode_not_eligible`). It also emits one `CatalogEntryChanged` event per entry it changes, besides `tenant.credential_catalog.changed`.
- **EUD-266 — CORS on `/api/**`** allows the `If-Match` request header and exposes `ETag`, `Location`, `Deprecation` and `Link`, so a cross-origin portal can use the catalogue API.
- **EUD-266 — The per-tenant catalog cache holds the enabled entries with their configuration.** It is still per instance with a 5-minute TTL: after a change, other replicas may serve the previous configuration for up to 5 minutes.
- **EUD-266 — `validity_days` and `subject_extraction` of the credential type files are deprecated**: they only seed new catalog entries now.
- **EUD-323 — Code review fixes of the catalogue entry configuration.** The author of a `CatalogEntryChanged` event is the person of the verified access token (mandatee email, or `sub` without one), never the unverified `X-ID-Token`. An entry has size limits, answered as `400 BAD_REQUEST` with `violations` and enforced in the database by `V17`: `subject.separator` up to 16 characters without control characters (`V17` takes the column back to `VARCHAR(16)`), `subject.fields` up to 10 paths with no repeats, `search_identifiers` up to 10, and `default_days`/`max_days` up to 36500. Completing a row from its type file (on read and at start-up) no longer changes its version, so its `ETag` stays valid. The deprecated backoffice route audits denied writes as `CatalogEntryChanged` `PolicyDenied`, and its `unknown_credential_configuration` and `invalid_delivery_config` errors give a fixed `detail` with the request's values in `violations`.

### Changed (EUD-26)

- **Observability aligned with the Wallet EBW, the reference configuration.**
- **Traces use Spring Boot's native OTLP/gRPC exporter** (`management.otlp.tracing.transport: grpc`). Deployments must set `MANAGEMENT_OTLP_TRACING_EXPORT_ENABLED=true` and remove `SPRING_AUTOCONFIGURE_EXCLUDE`, which would turn this exporter off, `MANAGEMENT_OTLP_GRPC_TRACING_ENABLED` and `OTEL_EXPORTER_OTLP_ENDPOINT`. `OtlpGrpcTracingConfig` is removed: its dual export (HTTP to Jaeger plus gRPC to the collector) is no longer used in any environment.
- **Masking**: URL-encoded emails (`%40`) are now masked, as they reach the DEBUG logs in query strings. Authorization codes (`code=` or a JSON `code` field whose value has a digit), `otp`, `id_token` and camelCase token keys are now masked. An empty argument array replaces `null` in masked events, and a null MDC no longer fails.
- **Exceptions and key-value pairs are masked on their way to OpenObserve.** The message, causes and suppressed exceptions now travel masked in `exception.type`, `exception.message` and `exception.stacktrace`, which depend on `captureKeyValuePairAttributes`.
- **More values are masked**: keys with a prefix or in camelCase (`db_password`, `jwtSecret`, `vp_token`), `pre-authorized_code`, `txCode`, `pin`, `Authorization: Basic`, the disclosures and key binding JWT of an SD-JWT, unsigned JWTs and the whole of a quoted value with spaces. Numeric key-value pairs are masked by their key. Messages over 16 KB are truncated before masking. The email, JWT and `code` rules stay linear on long inputs.
- **Reactive context**: `ReactorContextPropagationConfig` replaces the hook in `IssuerApiApplication.main`, and `CustomObservationHandler` logs each observation's lifecycle at DEBUG.
- **Console pattern**: the same as the other services, now with the service name and tenant. The `io.micrometer.registry.otlp` and `io.opentelemetry.exporter` loggers leave DEBUG, and `SpringApplicationProperties`, which only `MicrometerMetricsConfig` read, is removed.
- **The service reports as `issuer-core`** (was `in2-issuer-backend`) in traces, metrics and logs, the name set by the observability convention: `spring.application.name` is now `${OTEL_SERVICE_NAME:issuer-core}`, the same pattern as the Verifier and the Wallet EBW. OpenObserve filters or dashboards on `in2-issuer-backend` must use the new name.

### Added (EUD-271)

- **EUD-271 (EUD-247) — `POST /api/v1/issuances/{id}/revocation`, the revocation contract for operators and systems.** The process is identified in the path and `reason` (1 to 280 characters, internal, never sent to the holder) in the body; `204` with no body. Rejections, all as `application/problem+json` with `instance` set to the request path and rejecting without changes:
  - `400 BAD_REQUEST` with `violations` for an `id` that is not a UUID or a missing, blank or longer `reason`.
  - `401 invalid_token` for a token without an organization. A token without `credential_type` is decided by its powers, as EUD-272 does for any caller.
  - `403 insufficient_permission` / `tenant_mismatch`, also for an `id` that does not exist and for a SysAdmin on the `platform` tenant, whose view is read-only.
  - `404 issuance_not_found` for a process that does not exist or is out of the caller's scope, with the same body.
  - `409 already_revoked` for a revoked attestation, without repeating any effect, and `409 not_revocable` for any other non-Valid status or an attestation with no position in a status list.
  - `503 status_list_unavailable` with `Retry-After: 5` when the list cannot be marked.

### Changed (EUD-271)

- **EUD-271 — The status list and the issuance process commit in one transaction.** The list is sealed first, outside the transaction, so a QTSP failure writes nothing; then the conditional update of the list and the move to `REVOKED` commit together or not at all, on every revocation path (new route, alias, `PATCH`, queue and OID4VCI notification). Of two simultaneous revocations one applies and the other gets `already_revoked`, and the holder gets one notice. A bit left set by an older divergence, with the process still `VALID`, is completed by the next revocation.
- **EUD-271 — A lost race on a status list is detected.** `StatusListRepository.updateSignedAndEncodedIfUnchanged` lacked `@Modifying`, so it never returned the affected rows and the optimistic check on the list did not run: two simultaneous revocations of attestations of one list could lose a bit. The loser now retries against the current list, three attempts at most with exponential backoff and jitter (SEC-25), since each one asks the QTSP for a new signature.
- **EUD-271 — The revocation audit identifies who revoked, not the holder.** The `credential.revoke.*` events go to the logs (stdout and OTLP), so they carry no holder name, email nor document: the holder reaches the encrypted audit store with the audit events of EUD-244 (PR #238), which complete AC-13. The route of the contract traces rejected requests, `requesterOrganizationId`, and identifies a system or an SD-JWT attestation by its token instead of `anonymous`. No token nor attestation content is logged.

### Fixed (EUD-271)

- **EUD-271 — The actor of a revocation comes only from the verified access token.** It came from the principal, which is read from an `X-ID-Token` whose signature is not checked, so a caller with a valid token could name somebody else as the actor. It is now the email of the mandatee of a W3C attestation, the `email` of the `mandatee` for a person of an SD-JWT attestation, or its `id` (the DID) for a system, whose `sub` is the IP address its attestation declares. It applies to the new route, the alias and `PATCH`, which traced such callers as `anonymous`.
- **EUD-271 — A revocation rejected with a 401 leaves a trace (EUD-247 AC-10).** The security chain answers it before any controller, so it left none (or only `auth.failure`). `POST /api/v1/issuances/{id}/revocation` now records `credential.revoke.failed` with the id, the reason if the body has one (at most 8 KB are read), the error type and `declaredClientAddress`, the address the request declares (the first value of `Forwarded` or `X-Forwarded-For`, chosen by the client, so it is not evidence). Nothing in such a request is verified, so the actor is `anonymous` and the token is not read.
- **EUD-271 — A 401 of the management API sets `instance` to the request path.** `ProblemAuthenticationEntryPoint` answered with a random UUID, while the contracts of `/api/**` (the revocation route among them) set the request path, as the other errors of the route do. Other paths keep the UUID.
- **EUD-271 — A `reason` that is not a JSON string is rejected.** Jackson turned a number or a boolean into text, so `{"reason": 5}` revoked the attestation. It now answers `400 BAD_REQUEST` with the violation on `reason`.
- **EUD-271 — A malformed id on `PATCH /api/v1/issuances/{id}` can no longer forge a log line.** With `status=REVOKED` the route does not check the shape of its id, and the JDK repeats it in the message of `UUID.fromString`, which reached the `status=failed` log line with its line breaks. The error text now goes through `quoteIfNeeded`, and `sanitize` removes line breaks in a form that CodeQL `java/log-injection` recognizes. Both live in `statuslist.domain.util.LogSanitizer`, so the status list adapter no longer imports the application layer; the error handler of the route quotes the request path the same way.

### Deprecated (EUD-271)

- **`POST /w3c/v1/credentials/status/revoke` is a deprecated alias** of the new route, with its current body and error codes, because the portal calls it without a reason. Each call logs `deprecated=true`.

### Fixed (EUD-307)

- **EUD-307 — The issuances API answers as the public guides say.** Built on EUD-272, which already requires `Onboarding · Execute` of the tenant for the listing, the detail, withdrawing and archiving (`403 insufficient_permission`), and issues product certifications with `delivery: direct` without `X-Id-Token`.
  - A `{id}` that is not a UUID in its canonical form answers `400 BAD_REQUEST` (new `MalformedIssuanceIdException`, read by `IssuanceIds`) on `GET` and `PATCH /api/v1/issuances/{id}`, instead of `404`. It is still decided first, so a caller who may not do the action gets `403`, and it is traced as `<malformed>`. Shortened forms that `UUID.fromString` accepts (`1-1-1-1-1`) are malformed too.
  - Every error of the management API (`/api/**`) written by `ErrorResponseFactory` (Problem Details) is served as `application/problem+json` (RFC 9457), also from endpoints that declare `produces = application/json` and for clients that accept only `application/json`. The new `ExchangeContextWebFilter` puts the exchange in the Reactor context so the factory can set the header; a response already committed is left as it is. The protocol endpoints (OAuth, OID4VCI, well-known) keep `application/json`, as RFC 6749 and OID4VCI require.

### Changed (EUD-305)

- **EUD-305 — The wallet link of the credential offer email is built by the email service.** `CredentialOfferServiceImpl` no longer reads `issuer.wallet_url` nor builds a wallet link: it hands the standard `openid-credential-offer://?credential_offer_uri=...` offer to the email service, which reads `issuer.wallet_url` (optional) and builds `<issuer.wallet_url>/protocol/callback?credential_offer_uri=...` for the "Open in Wallet" button and the QR, or keeps the standard offer when the tenant configures no wallet. No change for the holder: the email carries the same links as before. The template variable for the button is now `walletLink`.

### Changed (EUD-272)
- **EUD-272 (EUD-253) — Power-based authorization of issuance, query, revocation, withdrawal and archiving.** A single decision point (`PowerAuthorizationService`) decides actions `E1`–`E7`, `E9`, `C1`, `C2`, `R1` and `R2` from the caller's powers, the `X-Tenant` of the request and the organization stored with each process, following the action matrix of the PRD (`authorization/authorization-matrix.yaml`). The rules are configuration: `APP_AUTHORIZATION_MATRIX_PATH` points to an external copy that is re-read when it changes (no redeploy, no restart); an invalid change is rejected and the previous rules stay. Persons and systems get the same decision, for every attestation type.
  - The tenant administrator is recognized by `organization · <tenant> · Onboarding · Execute`, no longer by `tenant_config.admin_organization_id`. **Deploy note:** current tenant administrator attestations must be reissued with that power (operation, point 2).
  - `GET /api/v1/me` can answer the new role `USER` (an attestation of the tenant without administration powers), which can no longer list, see, withdraw, archive or issue.
  - The platform administrator no longer bypasses the checks: inside a tenant it acts as its administrator (same checks, traced as a security action); from the `platform` tenant it can only read.
  - Issuance requires the power of the tenant's domain. Product certifications (`gx:LabelCredential`) require `domain · <tenant> · Certification · Attest`, whatever the user type, and no longer need `X-Id-Token` (the header is ignored).
  - Who may grant each power (FR-10) is an explicit rule: the tenant administrator power only the platform administrator (`E4`); administering an organization and certifying, the tenant administrator (`E3`, `E5`), in any tenant — the `multi_org` and "only on behalf" restrictions are gone; a power outside the tenant's domain, only the platform administrator (`E9`).
  - The organization of a process is the caller's or, for a tenant administrator, the new optional `organization` field of `POST /api/v1/issuances` (EUD-268); it is never read from the content. Types without `organization_extraction` (Doctor ID) are now issued and stored with an organization.
  - Listing and detail require `Onboarding · Execute` of the tenant, decided as `C2` for a system (an access token of a LEAR machine attestation) and as `C1` for a person, each with its own rule and trace; an organization administrator sees its organization only. The detail, a revocation (`R1`), a withdrawal (`E7`) and an archiving (`R2`) are decided on the organization stored with the process: another organization's answers `404 issuance_not_found` (no longer `403 "from another organization"`, which disclosed that the process exists) and the trace keeps the reason (`resource_out_of_scope`). A process stored without an organization (issued before EUD-272) belongs to none. A process that is not in the tenant is decided (and traced) before it is not found, the same for the four actions; a revocation with a malformed id answers `404` instead of `500`. A malformed id is traced as `<malformed>`, not as the string the client sent.
  - The token must have been issued for the request's tenant on every route, also `GET /api/v1/me` and the catalog (`403 tenant_mismatch`, traced): a platform administrator's token of the `platform` tenant can no longer withdraw or archive in another tenant. From the `platform` tenant, every action that writes — revocation included — is denied by the decision point with `reason: platform_tenant_read_only` and traced.
  - An access token that names no organization (`app.management-token.org-id-json-path`, blank included) is rejected as invalid (`401`) instead of being decided with a null organization.
  - Every decision is audited (`authorization.permit` / `authorization.deny`) with caller, user type, action, power (`recognizedByPower`, the power that gave the caller its user type, and `powerEvaluated` when the action requires a specific one), resource, reason and `processId`; the issued attestation is audited as `issuance.created` under the same `processId`. The caller is identified by its attestation (`vc.id` or, for an SD-JWT attestation, its status list entry) or, without either, by the token id (`jti`): the token's `sub`, the mandatee's email, is no longer kept nor logged (`callerSubject` is gone).
  - The matrix is read strictly: an unknown or misspelt key, a power pattern without type, domain, function or action, an action without `writes`, a recognition order whose last type is not the catch-all, a missing action the issuer decides, no rule for powers outside the tenant, a power of the tenant the matrix relies on (recognizing a user type or required by an action) without a rule saying who grants it, an action for given attestation types without `requires_power`, or a `platform_tenant` other than `read_only` (required for a user type recognized by a platform power) reject it. A power of a platform domain (`EUDISTACK`) is always outside the tenant, also in a tenant named like it. The external file is checked every 2 s by a scheduled task (no file I/O on the request path) and a change is detected by its SHA-256. Every load and rejection is audited (`authorization.policy.loaded` / `authorization.policy.rejected`, with version and digest). **Deploy note:** a configured `APP_AUTHORIZATION_MATRIX_PATH` whose file is missing now fails startup instead of falling back to the bundled matrix.
  - A denial answers a fixed `detail`; the rule that denied is the `reason` code (the message, which names matrix actions and powers, stays in the log). A type not enabled in the tenant (`AC-15`) is now `403 insufficient_permission` with `reason: credential_type_not_enabled`.
  - The power type is compared in lowercase only (`Domain` is not recognized).
  - A power with a field and its `tmf_` alias that differ (`function` and `tmf_function`) is rejected at issuance with `400 payload_validation_error` and traced as `power_alias_conflict`, and it does not count when it arrives in a token: Jackson resolves each field on its own, so it could be read as a combination that no rule decided. With the same value in both keys, or with only one of them, the power is decided as usual.
  - Only a user type recognized by a platform power may be `platform_tenant: read_only` (the matrix is rejected otherwise), and the read-only view of every tenant is only for the platform administrator.
  - The tenant is taken only from the `X-Tenant` header, never from the request host (point 12). **Deploy note:** the entry infrastructure must always set it (EUD-274).
  - A process out of the caller's scope and one that does not exist answer the same `404 issuance_not_found`, with the same `detail` and without echoing the id, also on `GET /api/v1/issuances/{id}`, so the response does not reveal that the process exists. An id that is not a UUID cannot name a process and answers `400 BAD_REQUEST` (EUD-307). **Breaking only for a client comparing the code:** that route no longer answers `credential_not_found`, a code the issuer no longer has.
  - The trace of a decision on a process that is not in the tenant says `resourceFound=false`, so probing ids does not read as a permitted access to a process, and a malformed id is traced as `<malformed>` on every route.
  - `POST /w3c/v1/credentials/status/revoke` decides an id that does not exist too, like `PATCH /api/v1/issuances/{id}`: a caller who may not revoke gets `403` whether or not the id exists.
  - New `LearIssuancePolicyException` reason codes: `tenant_admin_delegation_requires_platform_admin`, `foreign_domain_delegation_requires_platform_admin`, `certification_power_required`, `platform_tenant_read_only`, `authorization_rule_missing`, `credential_type_not_enabled`; removed `onboarding_delegation_requires_multi_org`, `onboarding_delegation_same_org`, `certification_delegation_requires_multi_org`, `mandator_organization_missing`, `on_behalf_requires_multi_org` (deploy with the matching `eudistack-mfe-credential-manager`).

### Removed (EUD-272)
- **EUD-272 — per-type issuance policy and content-based extraction**: `issuance_policy`, `organization_extraction` and `policy_extraction` are no longer read from credential profiles (unknown keys are still ignored), together with `PolicyContext(Factory)`, `PolicyEnforcer`, the `Require*Rule` classes, `IssuancePdpService`, `StatusListPdpService` and `DynamicCredentialParser`.
- **EUD-272 — `CallerResolver`** (domain) is replaced by the `CallerProvider` port and its `JwtCallerProvider` adapter (infrastructure): the decision point imports nothing from Spring Security or Nimbus.

### Added (EUD-301)

- **EUD-301 — Additional business attributes in SD-JWT VC issuance**: attributes that a profile's `sd_claims` does not list are no longer dropped silently; they are issued as selectively disclosable claims.
- **EUD-301 — Reserved claim names**: an additional attribute named like a claim the issuer owns (`iss`, `vct`, `cnf`, `status`, `iat`, `exp`...) is rejected with `payload_validation_error`.

### Changed(EUD-301)

- **EUD-301 — Issuance payload validated against the full per-format schema**: types without a `mandate` subtree, such as DoctorID, are now validated too. A missing mandatory attribute or a declared attribute with the wrong data type is rejected with `payload_validation_error`.
- **EUD-301 — Credential profiles synced**: DoctorID v1 now follows the DC4EU schema (`givenName`, `familyName`, `personal_administrative_number`, `medical_board`, `medical_speciality`, `legally_entitled`) and LEAR Employee W3C admits additional attributes in `mandatee` and `mandator`.

### Fixed
- **HTTP traces and `http.server.requests` report the real tenant instead of `unknown`.** The global observation filter overwrote the tenant set by `TenantServerRequestObservationConvention`, because it read the MDC when it was already empty. It now keeps a tenant already on the observation. OpenObserve filters or dashboards on `tenant=unknown` must use the real tenant. Paths without a tenant, such as `/health`, stay `unknown`.
- **Issuance no longer fails with `400 payload_validation_error` when an optional text field arrives as `null`** (for example `mandator.serialNumber` from the issuance form). Optional string properties declared by the credential profile that arrive as `null` or `""` are removed before the payload is validated, authorized and signed, so they never end up in the credential. The profile schemas do not change.
- **EUD-305 — The `ui` delivery returns the standard OID4VCI credential offer (`openid-credential-offer://?credential_offer_uri=...`) instead of an https link to our wallet.** The issuer used to convert the offer into `https://<wallet>/protocol/callback?credential_offer_uri=...`, deriving the wallet from the request host (`UrlResolver.publicWalletBaseUrl`, custom domains registry field `wallet`), so integrators received something different from the published guide and contract. The issuer no longer knows or resolves wallets: `responses[0].body.credential_offer_uri` and the bootstrap endpoint's `Location` header carry the standard form unconverted, and the client decides how to present it (QR, link to its own wallet, same-device hand-off). **Breaking for current `ui` integrators (DOME)**, who must build the link to their wallet themselves; `eudistack-mfe-credential-manager` must be deployed together with this change so its QR stays scannable with the phone camera.
- **EUD-305 — Credential offer emails link to the tenant's configured wallet, or carry the standard offer when there is none.** The button and the QR read the tenant config key `issuer.wallet_url` (now optional): with it they open `<issuer.wallet_url>/protocol/callback?credential_offer_uri=...`; without it the email is still sent and carries `openid-credential-offer://...`. There is no default wallet. The refresh from the email link follows the same rule. `EmailService` no longer requires `issuer.wallet_url` (it was read as mandatory only for an unused `walletInstallUrl` template variable), and the template variable `walletDeepLink` is renamed `credentialOfferLink`.
- **The support link of the revoked / expired and credential-failure emails is no longer the hardcoded DOME ticketing URL for every tenant**; it comes from the tenant branding `support-url`.
- **`GET /api/v1/issuances/{id}` answers a malformed `id` with `400 BAD_REQUEST`** (EUD-307) instead of a generic `500`, and no longer echoes the malformed value in the error message.
- **Improved credential offer redemption flow**: the redemption of a credential offer now marks it as consumed instead of deleting it from the cache, and respects a logical expiry. This enables the OIDC4VCI endpoint to return `410 Gone` with specific error codes (`credential_offer_expired` or `credential_already_issued`) for a retention period, replacing generic errors and allowing for better UX in the wallet.
- **I-03 — LEAR issuance policy denials now carry a stable `reason` code.** `RequireLearCredentialIssuanceRule` throws `LearIssuancePolicyException` (a subclass of `InsufficientPermissionException`, so status and `type` stay `403 insufficient_permission`), and the error body gains an optional `reason` member (`onboarding_delegation_same_org`, `on_behalf_requires_tenant_admin`, …). Clients can now explain which business rule rejected an on-behalf issuance instead of showing a generic error. Additive contract: the member is omitted for every other error.
- **Credential offer refresh returns `410 Gone` with functional error code `credential_offer_gone` when the offer has already been issued or is no longer in `DRAFT` status.** This replaces the generic 500 error and allows the frontend to display a specific, localized message to the user.
- **Credential offer refresh answers every non-`DRAFT` status the same way** (`410 Gone`, `credential_offer_gone`): an issued or valid credential no longer gets its own `credential_already_active` response, so the refresh screen shows the same "credential not available" message as for a revoked one. `CredentialAlreadyActiveException` and the `credential_already_active` error type are removed before release; `eudistack-mfe-credential-manager` drops its "Credential already active" screen in the same change, so both must be deployed together.
- **`JWTVerificationException` mapping moved to the infrastructure layer.** In the reactive authentication flow, this exception is now explicitly mapped to `BadCredentialsException` within `CustomAuthenticationManager`, ensuring a consistent 401 response without coupling the domain exceptions to Spring Security.
- **Improved JWT validation error handling**: `JWTVerificationException` is now mapped to `BadCredentialsException` in `CustomAuthenticationManager`, ensuring it is correctly handled by the security filter chain (returning 401). This keeps the domain decoupled from Spring Security.
- **Refined exception mapping**: `JWTParsingException` and `ParseException` are now mapped to `400 Bad Request` in the `SharedExceptionHandler`, avoiding generic `500 Internal Server Error` responses for malformed tokens or requests.
- **Enhanced error messages**: Global error messages were updated to be more informative when parsing or validation fails.
- **`SignDocServiceImpl` no longer rejects a QTSP that mints a fresh, single-use leaf certificate per signing operation** (Digitel's sandbox CSC endpoint): the leaf certificate embedded in the signed document's `x5c` legitimately differs (same subject/issuer, different serial number and validity window) from the certificate `getCredentialInfo()` returned before signing, so comparing them for exact equality was rejecting otherwise-valid signatures. The cryptographic verification against the certificate actually used to sign is unchanged and remains mandatory.
- **JAdES signatures marking `sigT` (signing time) as a critical header (RFC 7515 §4.1.11) are no longer rejected.** `buildVerifier` now declares `sigT` as a deferred/acknowledged critical header, so Nimbus proceeds with the underlying RSA/EC signature check instead of failing closed on a `crit` entry it previously had no way to process.

### Changed
- **Transactional emails redesigned (header / body / footer, per-tenant branding).** `tx-code`, `credential-offer` (default, non-KPMG), `revoked-expired-credential` and `credential-failure` emails now share Thymeleaf fragments (`templates/fragments/email-layout.html`), use the Blinker font with black text on white (light colour scheme requested to mail clients), centre their content and drop the coloured title bar: its text is now the email **subject**. Branding comes per tenant from the new `email-branding.yaml` (`@ConfigurationProperties("email-branding")`): the support and knowledge-base URLs fall back to the `default` block; the logo and the header background show only when the tenant's block sets `logo: true` / `header-background: true`, independently of each other and with no fallback (without a logo the header closes the gap); social links (GitHub, LinkedIn) show only when the tenant lists them. Tenants without a block get the default links and no images or social links. Images are PNG files with fixed names served from `eudistack-platform-assets` (`tenants/<tenant-id>/email/logo.png` and `header-bg.png`, the latter exactly 640x190px: the header takes that fixed height when it has a background); the warning, GitHub and LinkedIn icons ship with the app as inline images. Adding a branded tenant = upload its images and add its block. The "QR code expired?" and "Need help?" lines of the offer email moved to its footer.
- **Email subjects are computed in `EmailServiceImpl`**: offer = `Your {display name} credential is ready` (tenant `display_name` from `tenant_registry`), tx-code = `Your Activation Code`, revoked / expired = their title. The `subject` parameter was removed from `EmailService.sendTxCodeNotification` and `sendCredentialOfferEmail`. The KPMG path (`credential-offer-email-v2`, `email.activation.subject`) is unchanged.
- `build.gradle`: `-Demail.previews=true` is forwarded to the test JVM.
- **Decoupled `JWTVerificationException` from Spring Security.** The exception no longer extends `AuthenticationException`, reverting to a standard `RuntimeException` to preserve domain purity.
- **Refactored `JWTVerificationExceptionTest` assertions.** Multiple independent `assertThat` calls were joined into a single fluent assertion chain for better readability.
- **`ApiClientAuthenticationServiceImpl` no longer hard-codes the dummy BCrypt hash** used to equalise the response time of unknown `client_id`s (ES-03). It is now generated at startup with the configured `PasswordEncoder`, so it is always valid and has the same cost as the stored client secrets; no configuration is needed. Secrets longer than BCrypt's 72-byte limit are now denied as `invalid_secret` instead of surfacing as a repository failure.
- **Removed the unused `ISSUANCE_STATUS_CREDENTIALS` path (`/issuance/v1/credentials/status/**`)** and its `permitAll()` entry in `SecurityConfig`: no controller serves it, so it only left an anonymous-by-default prefix open for any future endpoint.
- **`TenantSchemaFlywayMigrator`** relies on Flyway's native schema creation (`createSchemas(true)`) instead of concatenating a `CREATE SCHEMA` statement by hand. The tenant schema name is validated beforehand and must be lowercase, start with a letter and be at most 63 characters (tenant names up to 56 characters once the `_issuer` suffix is added); an invalid name aborts the startup.
- **`CorsConfig`: `/api/**` no longer accepts any origin** (SonarCloud S5122). The paths external wallets call (`/.well-known`, `/oid4vci`, `/oauth`, `/credential-offer`, `/w3c`, `/token`) keep the wildcard origin, without credentials; `/api/**` (backoffice, issuances, me, intake) only accepts the origins in `cors-origins.yaml` (`app.cors.origins-path`, via `CorsOriginsLoader`, empty by default). Same-origin callers (the admin portal behind the reverse proxy) and server-to-server callers are unaffected; a deployment that calls `/api/**` cross-origin must list its origin.

### Added

- **`issuance.payload.optional_string.removed` counter** (tags `credential_configuration_id`, `path`, `reason`): counts the optional text properties removed from the issuance payload because they arrived as `null` or `""`, so it can be checked after deployment whether any client other than the issuance form relied on sending them. The property value is never recorded.
- **`EMAIL_ASSETS_BASE_URL`**: tenant-assets root of the environment for the email images (`email-branding.assets-base-url`), required: no default, set per environment by `eudistack-platform-iac` and locally by `local-env/compose.yaml`. Startup fails if it is missing or blank or a social link `type` is not `github` / `linkedin`.
- **`EMAIL_BRANDING_PATH`**: location of the email branding file (e.g. `file:/etc/eudistack/issuer/email-branding.yaml`). When set, it replaces the bundled `email-branding.yaml` entirely, so each environment configures its own links and image flags per tenant; unset, the bundled file is used.
- **`environmentLabel` in `tenants-custom-domains.yaml`** (optional, per entry): short label (`SBX`, `Dev`, `Dev2`) prefixed as `[label] ` to the subject of the credential-offer email when the request arrives through that entry's issuer host. Carried to the email through the Reactor context by the new `EnvironmentLabelWebFilter`; absent in schedulers and on hosts without a label.
- `TenantRegistryService.getDisplayName(schema)` (cached, falls back to the schema name) and an email preview generator (`./gradlew test --tests '*EmailPreviewGeneratorTest' -Demail.previews=true` writes `build/email-previews/*.html`).
- **DOME Issuer → EUDIStack migration scripts (US05)** in `dev-tools/scripts/dome-migration/`: the staging load, ETL, reconciliation and rollback scripts (`01`–`04`) and their runbook, moved from `eudistack-platform-dev` with their content unchanged. `.env`, `.venv/`, `reports/`, `*.csv` and `__pycache__/` are git-ignored, since they hold credentials and environment data.
- **DOME migration — `created_at` backfill** in `dev-tools/scripts/dome-migration/`: `05_backfill_created_at.py` fills the `created_at` left `NULL` on migrated DOME issuances, taking it from the credential's `validFrom`/`issuanceDate`. Rows without a usable date, or whose date is later than `updated_at`, are skipped and listed in a CSV report under `reports/`. `05_backfill_created_at_rollback.py` undoes a real run from that report. Both are documented in `runbook_migration_US05.md` (step 4.6 and §10).
- **`IssuanceSummary` (`GET /api/v1/issuances`) gains `created_at` and `expires_at`** (UTC, `yyyy-MM-dd'T'HH:mm:ss'Z'`), mapped from the existing `Issuance.createdAt` and `Issuance.validUntil` (`expires_at` is left out of the response when no expiration is set, since the API omits null fields). Purely additive, no migrations; feeds the credential-manager dashboard's "Issued on"/"Expires on" columns (the UI presents `created_at` as the issuance date).
- **EUD-169 — Delivery modes become a column of the tenant credential catalog (FR-09, FR-02)**: `tenant_credential_profile` gains a `delivery_modes` column (`V13`, additive + idempotent + fail-closed guard, backfilled losslessly from the retiring `tenant_config` keys). `GET /admin/v1/credential-catalog` now returns, per entry, `deliveryModes` (effective modes: stored ∩ schema ceiling, or the ceiling itself when nothing is stored) and `schemaEligibleModes` (the ceiling alone, carried over from EUD-168's `schema_eligible_modes` contract). `PUT` gains an optional `deliveryModesByConfigurationId` map — omitting a type preserves its stored modes (no read-modify-write, engine-side `COALESCE` on the `UPSERT`); a mode outside the schema ceiling is rejected with `409 delivery_mode_not_eligible`; a malformed or incoherent declaration is `400`. Fully additive contract: the live `eudistack-mfe-credential-manager` consumer needs no change.
- **Closed the delivery-eligibility seam at issuance time**: `IssuanceWorkflowImpl` no longer re-implements the tenant-configuration-∩-ceiling intersection inline against a separate `TenantConfigService`-backed cache — it now consumes the same `DeliveryEligibilityResolver` the admin-facing catalog reads through, so issuance can never accept a mode the catalog would reject, or reject one the catalog promised.
- **EUD-169 — `GET /admin/v1/credential-catalog` opened to the tenant's operator (`LEAR`) role**: the operator, who is the actor that ultimately issues a credential, can now read the catalog (eligible delivery modes and schema ceiling per type) to know its options before attempting an issuance, instead of discovering them only against an issuance rejection. `PUT` remains administrator-only — the write authorization check no longer delegates to the read check, so this change cannot silently propagate to the write path.

### Removed

- **The parallel delivery-config module** (`/api/v1/backoffice/delivery-config/{credentialConfigurationId}`, `TenantDeliveryConfigService(Impl)`, backed by `tenant_config` keys `issuer.delivery.modes.*`) — superseded by the catalog column above (EUD-169, single cutover). The `tenant_config` keys themselves are left in place, inert (no code path reads them anymore) as a rollback safety net; their physical purge is tracked as separate tech debt.
- **`PATCH /api/v1/backoffice/credential-catalog` (AC-11), withdrawn before release.** Design review concluded the endpoint was speculative: the live `eudistack-mfe-credential-manager` consumer always holds the full catalog and can already reconstruct a complete `enabledConfigurationIds` set for `PUT`, so the narrower write path this endpoint existed to make safer (an admin forgetting an already-enabled type on a `PUT` and silently disabling it) is not a real risk for this Story's own frontend. Removed entirely rather than kept unused: `patchDeliveryModes`, `TenantCredentialProfileService(Impl).updateDeliveryModes`, `TenantCredentialProfileRepository.updateDeliveryModesIfEnabled`, `UpdateDeliveryModesRequest`, and all their tests. `PUT` (full replace) is unaffected and remains the only write path. Never merged to `main` and never called by any consumer, so this is a clean revert, not a deprecation.
- **`EndpointsConstants.ISSUANCE_RETRY_SIGN_CREDENTIALS`** (`/issuance/v1/retry-sign-credential/{id}`): no controller maps it any more and nothing referenced it.
- **EUD-305 — Wallet resolution in the issuer**: `UrlResolver.publicWalletBaseUrl`, the `app.wallet-base-path` property, the `wallet` field of `TenantCustomDomainsLoader` (and `findWalletUrlByIssuerHost`), and the wallet base URL parameter carried from `IssuanceController`, `BootstrapController` and `CredentialOfferRefreshController` through `IssuanceWorkflow`, `CredentialOfferRefreshWorkflow` and `CredentialOfferService`. The custom domains registry now ignores unknown fields, so a file that still carries `wallet` (the local nginx entrypoint routes the wallet host from it) keeps loading.

### Tests (TECH-DEBT — SonarCloud coverage)

- **Branch-focused unit tests for the services with the most uncovered branches**: `IssuanceServiceImpl`, `Oid4VciCredentialWorkflowImpl`, `ProofValidationServiceImpl`, `DpopValidationService`, `AccessTokenServiceImpl`, `ClientAttestationValidationService`, `DynamicCredentialParser`, `SdJwtPayloadBuilder`, `GenericCredentialBuilder` (SD-JWT path) and the CSC v1/v2 certificate info mappers. They exercise the error, empty-input and alternative-flow paths that were previously untested, so overall coverage clears the SonarCloud quality-gate threshold.

### Security (EUD-169 — cross-tenant catalog disclosure, `/code-review` full-mode security audit, S1/F2/F3)

- **`GET`/`PUT /admin/v1/credential-catalog` now reject a caller whose access token's `tenant` claim does not match the resolved tenant** (`X-Tenant`/host, `TenantDomainWebFilter`) — `403 tenant_mismatch`. Previously, a caller holding a valid token for their own tenant could read or write **another** tenant's catalog by sending a different `X-Tenant` (S1, CRITICAL: the read side became reachable to any authenticated organization once `GET` opened to the operator role in this same Story, AD-16). SysAdmin is explicitly exempted — it legitimately administers tenants other than its own token's, the same accepted convention used elsewhere (`RequirePowerRule`'s bypass). `AccessTokenService` gains an additive `getTokenTenant(String)` method (`AccessTokenServiceImpl`, `IssuanceController`/`MeController` untouched, scoped fix — the shared root cause is tracked as `TDG-21`).
- **Denied authorization attempts on the catalog (wrong role, or the new tenant-mismatch check above) are now audited** (`authorization.deny` / `tenant_isolation_breach`, `AuditService.auditFailure`) — previously only a successful write left an audit trail; a rejected attempt to read or change a tenant's delivery-mode policy left no trace at all (F3). The tenant-mismatch case uses the `tenant_isolation_breach` event name so it can drive the cross-tenant-isolation alerting the SAD (§8.6/§8.7, SLO-9) already specifies. The already-existing SysAdmin cross-tenant *write* audit (F2) needed no separate "explicit intent" gate — that permissive behavior is the accepted, pre-existing convention (see `TDG-18`), not a defect; its remaining gap was the same missing audit trail this closes.
- **`enabledConfigurationIds` (`PUT /admin/v1/credential-catalog`) is now bounded** (`@Size(max=64)` + `@Pattern`), mirroring the sibling `deliveryModesByConfigurationId` map fixed earlier — an id previously reached an unsanitized log line / RFC 9457 `detail` (F4). The two exception handlers this Story touches (`UnknownCredentialConfigurationException`, `CredentialConfigurationNotEnabledException`) no longer echo the raw exception message to the client (`handleSafe` instead of `handleWith`, F5).
- **`findConfiguredDeliveryModes` now distinguishes "not enabled for this tenant" from "enabled but no delivery modes configured"** (F6) — previously both collapsed into the same empty result, and the issuance-eligibility resolver defaults an empty result to the schema ceiling; a type that was never enabled for a tenant could inherit ceiling eligibility instead of being refused. Fails closed with `409 credential_configuration_not_enabled` for a genuinely unenabled type.

### Fixed (EUD-169 — tech-debt cleanup ahead of `/code-review`, TD-5/TD-6/TD-8)

- The per-tenant delivery-modes cache now keys its "tenant absent" fallback on `Constants.SYSTEM_TENANT`, the same sentinel the connection factory already resolves `search_path` to (`public`), instead of an ad hoc `"unknown"` string that named nothing (TD-5).
- `chk_tcp_delivery_modes` (`V13`) now only accepts the 7 canonical, deduplicated, alphabetically-sorted CSV forms of `direct`/`email`/`ui` — previously a syntactically valid but non-canonical value (a duplicate, or out of order) also passed (TD-6).
- `TenantCredentialProfileRepository.deleteAllByCredentialConfigurationIdNotIn` now no-ops on an empty id set instead of reaching an engine-level `NOT IN ()` (TD-8) — unreachable via today's only caller, guarded for any future one.

### Tests (EUD-169 — close remaining ES-04/ES-10 multi-type coverage gaps, TD-2/TD-4)

- Added a second credential profile fixture (`gx.labelcredential.w3c.2`, unbound) to the test classpath so `CredentialCatalogTransactionalIT` can build a genuinely mixed multi-type payload against a real Postgres: concurrent writes now prove the type neither one declared survives untouched (ES-04), previously evidenced only indirectly (a partial single-type real-DB test). No production behavior change.

### Changed (EUD-169 — re-verification `/code-review`, H1)

- **`GET`/`PUT /admin/v1/credential-catalog` renamed to `.../api/v1/backoffice/credential-catalog`.** Pure path rename, no authorization or response-shape change (`EndpointsConstants.CREDENTIAL_CATALOG_PATH`): re-verification (H1) found the `/admin` prefix misleading now that AD-16 opened `GET` to the tenant's operator (`LEAR`) role as well as tenant-admin/SysAdmin — the path implied an admin-only surface the endpoint had already stopped being. Reverts to this application's own pre-existing convention for this functional area: the retired `DeliveryConfigController` (superseded by this Story, see the `Removed` entry above) used `/api/v1/backoffice/delivery-config/{credentialConfigurationId}` for an even more restricted (fully admin-only) predecessor. No change to authorization or response shape — still authenticated-only, `GET` still returns the full registry (enabled and disabled ids, needed by the settings UI to render both states), `PUT` still tenant-admin/SysAdmin-only. **Correction (re-verification `/code-review`, Ronda 3, 2026-09-10, `[F1]`):** the rename does widen this endpoint's CORS surface — `CorsConfig` registers `/api/**` with `allowedOriginPatterns=[*]` (`allowedMethods=[GET, POST, OPTIONS]`, no credentials), while `/admin/**` matched no CORS registration at all, so a cross-origin browser request carrying `Authorization` was previously blocked at preflight and now succeeds. Explicitly accepted as-is: this is the same CORS treatment already given to other `/api/**` endpoints (e.g. `GET /api/v1/me`), not a bespoke exposure introduced for this one; `PUT` stays outside `allowedMethods` so the write path is unaffected; and exploiting the read requires already holding a valid bearer token, at which point calling the API directly needs no browser at all. No code change.
- **Risk-acceptance (H1, same treatment already given to F1/F7/F8/F9)**: the underlying gap the path rename does not close — any authenticated organization can obtain a token genuinely valid for another tenant via that tenant's own public OIDC login client, and use it to read that tenant's catalog, because no org↔tenant membership check exists anywhere in the platform yet — is accepted as-is for this Story. See `technical-design.md` AD-16 and `quality-report.md` for the documented PO risk-acceptance and scope boundary.

### Fixed (EUD-169 — re-verification `/code-review`, M3/M4/N1/L2)

- **`TenantMismatchException` now goes through `handleSafe`, not `handleWith`** (N1) — the exception message embeds the caller-supplied `tokenTenant`/resolved-tenant values verbatim, the same class of gap already closed for the sibling handlers under F5.
- **A legacy env-suffixed tenant claim (e.g. `sandbox-stg`) no longer fails the tenant-match comparison on formatting alone** (M3) — `AccessTokenServiceImpl.getTokenTenant`/`PolicyContextFactory.extractTokenTenant` now apply `TenantIdentifiers.stripEnvSuffix` to the token side, mirroring the normalization `TenantDomainWebFilter` already applies to the resolved-tenant side.
- **`V13`'s legacy-data migration guard now rejects exactly the same non-canonical delivery-mode values its own tightened `CHECK` constraint rejects** (M4) — closes a regression from this Story's own TD-6 fix: a syntactically-valid-but-non-canonical legacy value (e.g. `ui,direct`) previously passed the step-2 guard and only failed later, at the step-4 `CHECK`, with an opaque Postgres constraint violation instead of the guard's intended clear error.
- **`CredentialCatalogController`'s ad hoc `"unknown"` tenant-context fallback replaced with `Constants.SYSTEM_TENANT`** (L2), the same sentinel this Story's own TD-5 fix already adopted for the identical purpose elsewhere in the codebase.

### Security (EUD-169 — re-verification `/code-review`, M2 — reopens and reverts F2)

- **`CredentialCatalogController.requireTenantMatch()` no longer exempts SysAdmin.** F2 (2026-09-09) had accepted the exemption as "the same convention already used elsewhere (`RequirePowerRule`'s SysAdmin bypass)" — re-verification (M2) found that premise false: `RequireTenantMatchRule`, the PDP rule that actually gates issuance and revocation, never exempts SysAdmin either, and the bypasses that do exist (`RequirePowerRule`, `RequireOrganizationRule`) only skip a narrower power/organization check that runs *after* a genuine tenant match already succeeded. The catalog's own exemption was the only place in the codebase that bypassed the tenant match itself. A SysAdmin administering a tenant other than their own must now hold a token whose `tenant` claim actually names it, exactly like every other role and every other tenant-match check in the platform.

### Tests (EUD-169 — re-verification `/code-review`, TD-3)

- **Added `CredentialCatalogHttpAuthorizationIT`: the catalog's first real HTTP → authentication → authorization → DB integration test with a genuine user JWT** (`LEAR`/operator), closing NFR-S-169-04's remaining coverage gap (previously split across a structural real-DB test, a controller test with a mocked `AuthorizationContext`, and a manual STG smoke — none of which exercised real signature/`iss` verification end-to-end). `PostgresIntegrationBase` gains `mintUserAccessToken`/`mintOperatorAccessToken`, signing through the same `JWTService.issueJWT`/`CryptoComponent.getECKey()` bean `CustomAuthenticationManager` verifies against — reusable by any future IT that needs to test role-based authorization end-to-end, not just this Story's own tests.

## [3.8.0] - 2026-09-07

### Fixed

- **`IssuanceHttpEnvelopeMapper` decided which channel carries `credential_offer_uri` by comparing `result.mode()` against string literals instead of asking `DeliveryMode.returnsUri` (tech-debt TD-16, found by code-review of `8bc5e72a`)**: a future `DeliveryMode` with `returnsUri = true` would have silently fallen into the `else` branch and reported no URI at all — the same root-cause class as the original B1 bug. `DeliveryMode` gains `fromValue(String)` (the lookup pattern `parse` already used, extracted); `buildChannelBody` now resolves the mode and branches on `isDirect()`/`returnsUri` instead of two literal comparisons. No behavior change for the 3 existing modes — `IssuanceHttpEnvelopeMapperTest`, `IssuanceControllerTest` and the new `DeliveryModeTest.FromValue` cases all green.


### Changed

- **Tech Debt — Atomic reactive writes for status list creation (`BitstringStatusListProvider`, H-02 / H-07)**: refactored `BitstringStatusListProvider.createNewList` to execute `save` (TX1) and `updateSignedCredential` (TX2) in short reactive transactions via `TransactionalOperator`, keeping the external HTTP/QTSP signing call outside of any transactional boundary, with a transactionally wrapped compensation delete on failure. Conforms to the module transactional policy (`persistence-layer-rules.md`, `reactive-code-analysis.md`).
- **Tech Debt (EUDISTACK-650) — Decouple `Issuance` persistence from the domain (H-05)**: `Issuance` no longer carries `@Table`/`@Column`/`@Version`/auditing annotations, and `IssuanceServiceImpl` no longer injects `R2dbcEntityTemplate` directly — same pattern already used by the `apiclient` bounded context (port + infrastructure entity + mapper). Added `IssuancePort` (domain), `IssuanceEntity` + `IssuanceMapper` + `IssuanceR2dbcRepository` + `IssuanceR2dbcAdapter` (infrastructure); `CredentialExpirationScheduler` and the Testcontainers ITs that seed `issuance` rows directly now depend on `IssuancePort` instead of the old Spring Data repository. Added an ArchUnit rule (`domainShouldNotDependOnSpringData`) blocking `..domain..` → `org.springframework.data..` going forward, with a documented, narrow exemption for the pre-existing `Tenant*` entities and `TenantCredentialProfileServiceImpl` (same debt, out of this ticket's scope). No behavior change: optimistic-locking `version` and auditing fields round-trip through the mapper exactly as before.
  - **Follow-up (code review, same ticket): closed the remaining `org.springframework.dao` leak.** `IssuanceR2dbcAdapter.insert`/`save` now map `OptimisticLockingFailureException` to the domain's `ConcurrentIssuanceUpdateException` at the infrastructure boundary, so `IssuanceServiceImpl` and `CredentialExpirationScheduler` no longer import a Spring Data-access type — `domainShouldNotDependOnSpringData` now also blocks `org.springframework.dao..`. Testcontainers seed helpers (`BitstringStatusListControllerRevokeIT`, `RevocationInstructionListenerIT`, `RevocationInstructionSingleTenantIT`) switched from `issuancePort.save` to `issuancePort.insert` to match production's `saveIssuance` path, and `IssuanceR2dbcAdapterTest` now asserts `insert`/`save` are mutually exclusive and covers the new exception mapping. No behavior change.
  - **Correction (EUD-168, found after this branch merged the change above): "no behavior change" did not hold for `holder_cnf`.** That field was added to `Issuance` by EUD-168 on a sibling branch and never carried over into the new `IssuanceEntity`/`IssuanceMapper` pair, so it silently stopped persisting — see the EUD-168 entry under Fixed below for the actual regression and fix.

### Added

- **Grant type persistence in OIDC4VCI issuance flow**: The `Issuance` entity now persists the original `grant_type` (e.g., `pre-authorized_code`, `authorization_code`) to allow the credential offer refresh flow to reuse the correct authorization method. This fixes an issue where refreshed offers always defaulted to `authorization_code`, breaking PIN-based flows. Includes DB migration `V12__Add_grant_type_to_issuance.sql`.
- **Remote signature error mapping (502)**: Added support for mapping 5xx errors from the QTSP during credential listing to `RemoteSignatureException`, providing more precise error causes.
- **`value_map` now propagates through `/.well-known/openid-credential-issuer`**: `CredentialProfile.ClaimDefinition` didn't declare a `value_map` field, so Jackson silently dropped it when deserializing credential profiles even though the source profile JSON already carried it (e.g. `gx.labelcredential.w3c.2`'s `gx:labelLevel` claim). The issuer metadata endpoint now serves it unchanged, letting clients map raw enum values (`P`) to their display label (`Professional`) without needing a separate, locally-bundled copy of the schema.

- **EUD-225 — Automatic credential revocation from a message-queue instruction (FR-11)**: an external client system can now publish a revocation instruction to a RabbitMQ queue and have the Issuer apply it with the exact same domain effect as an operator-initiated revocation (status change, status list publication, audit trail) — no human in the loop. Disabled by default (`issuer.messaging.revocation.enabled=false`, AD-6): a deployment with this Story merged behaves identically to before unless explicitly opted in.
  - `RevocationInstructionListener` (`@RabbitListener`, gated by the property above): validates the message at the border, resolves the effective tenant (`RevocationTenantBinding`, AD-8), writes the tenant into the Reactor `Context` before touching any repository, and bridges into the reactive pipeline with a bounded `block(30s)` confined to the AMQP container's own thread pool.
  - `HandleRevocationInstructionWorkflow` orchestrates message-level idempotency (`RevocationInstructionInbox`, a `revocation_instruction_inbox` table per tenant schema with an atomic `claim`/`release`/`markProcessed`/`markSkipped`) around the existing `RevocationWorkflow.revokeSystem`, translating "credential no longer revocable" into a silent no-op with its own audit trail rather than an error.
  - **AD-8 — single-tenant deployment mode**: `issuer.messaging.revocation.tenant-binding` lets a dedicated on-premise deployment declare its own tenant, so an instruction without a `tenantId` field is attributed to it; a discordant `tenantId` is rejected (`TenantBindingMismatchException`) rather than silently trusted. The default (empty) behavior — `tenantId` mandatory in the message, never inferred — is unchanged and covered by regression tests.
  - **AD-1 — the operator's caller token is no longer required for system-triggered revocation**: `RevocationWorkflow.revokeSystem` drops the vestigial `bearerToken` parameter (never used to authorize or sign in that path) and takes an explicit `actor` instead of resolving "unknown" from a non-existent security context (AD-3) — this also fixes the OID4VCI `credential_deleted` notification path's audit trail, which previously recorded `unknown`.
  - **AD-2 — re-signing a status list without an HTTP request behind it**: `PersistedStatusListPublicBaseUrlResolver` derives the public issuer base URL a status list was originally signed against directly from the persisted, already-signed list (fail-closed if it cannot), preserving the W3C Bitstring Status List / IETF Token Status List `id`/`sub` ↔ dereference-URL correspondence for system-triggered revocations.
  - Malformed payloads, unknown tenants, non-existent credentials and exhausted retries route to a dead-letter queue (`eudistack.revocation.instructions.dlq`) without blocking subsequent messages; a transient dependency failure (QTSP, database) retries with backoff (1s→2s→4s) and recovers within the configured attempts.
  - First messaging dependency of the platform (`spring-boot-starter-amqp`, Testcontainers RabbitMQ for integration tests) — see `docs/EUD-6-revocar-credencial/EUD-225/spec-deltas.md` SD-01/SD-02/SD-03 for the NFR thresholds, estimation and STG/PROD broker-provisioning deltas raised against the locked SRS.
  - **Fixed a pre-existing concurrency gap in `issuance` (SD-04)**, found while integration-testing the operator-vs-queue revocation race (ES-03): `Issuance` had no version column, so `IssuanceServiceImpl.updateIssuanceStatusToRevoked` (and 6 other `issuanceRepository.save()` call sites) could lose a lost-update race under real concurrency. Added a `version` column (`V11`, Spring Data R2DBC native optimistic locking); `updateIssuanceStatusToRevoked` now reconciles a lost race against an already-`REVOKED` row into the same no-op both revocation paths already handle (`InvalidCredentialStatusTransitionException`); the other 6 write sites translate the conflict into a new `ConcurrentIssuanceUpdateException` with a clear log line instead of a bare R2DBC exception. See `docs/EUD-6-revocar-credencial/EUD-225/spec-deltas.md` SD-04 for the full detail.
  - **`/verify` + `/code-review` remediation** (commit-hygiene rebase of the AD-1/AD-3 sequence; audit/log sanitization hardened against forged log lines and forged `key=value` fields, `declaredTenant` constrained to a fixed charset with a SHA-256 fallback; environment-suffix stripping fixed to never touch the tenant-binding mismatch comparison itself; `messageId`/`tenantId`/`reason` bounded at the message border; TLS required for the broker connection with an explicit local-dev escape hatch; RabbitMQ credentials can no longer be a literal `guest`; DLQ headers no longer carry raw exception detail; jittered retry backoff; a `revocation.instruction.processed{tenant,actor,outcome}` counter as the basis for AD-7's still-pending volume-anomaly alert) — see the commit history on `feature/EUD-225-revocacion-por-cola-de-mensajes` for the itemized findings (F1–F17, B-EC06, W1/W2).
  - **CI: fixed the SonarCloud Reliability Rating gate (rule `java:S8745`)**: `RevocationInstructionListenerIT` and `RevocationInstructionSingleTenantIT` each declared their setup across multiple `@BeforeEach`-annotated methods, whose relative execution order JUnit 5 does not guarantee within a single class. Consolidated each into one `@BeforeEach` calling the (now private) setup steps in an explicit, documented order — no behavioral change, both classes pass unchanged.
  - **R1 (targeted re-verification, found after the pass above): `auditAttempted` had its own residual of the same forged-field vulnerability** — it wrapped `formatDetails()`'s output in a second, literal `details="{}"` quoting layer that didn't compose with `formatValue`'s own escaping, so a value needing its own quotes closed the outer one early and leaked as bare top-level fields. `auditSuccess`/`auditFailure` never had this second layer; `auditAttempted` now matches them exactly. Deployment-hardening items from the same re-verification pass (broker TLS certificate validation depth, the `allow-insecure-transport` escape hatch also weakening the `guest` credential rejection, DLQ queue bounds, revocation-counter tag cardinality on the failure path) are deliberately deferred — see `docs/EUD-6-revocar-credencial/EUD-225/tech-debt.md` TD-4..TD-8 — because this integration is not provisioned for any client today (`enabled=false`, nothing in `eudistack-platform-iac`) and is meant to demonstrate the capability for tender purposes; the broker-hardening work is scoped to whenever a real customer integration is undertaken with infra.
  - **PR review findings (GitHub Advanced Security / CodeQL + Copilot code review, found after the PR was opened):**
    - **Log injection (`java/log-injection`, 3 instances) in `RevocationWorkflow.revokeInternal`**: `issuanceId` reached several `log.info`/`log.debug` statements unsanitized. It is already boundary-validated as a well-formed UUID on the queue path (`RevocationInstructionMessageMapper`), but the operator HTTP path's `RevokeCredentialRequest.issuanceId` only had `@NotBlank` — no format constraint — so a crafted value (e.g. containing a newline) could forge a fake log line via that path. Added a `@Pattern` UUID-format constraint to `RevokeCredentialRequest` (closing the gap at the boundary, matching what the queue path already enforces and what the `Issuance.issuanceId` column type actually is) and, defense-in-depth, quote/escape the value for every log statement in `revokeInternal` — the raw value is kept for the actual lookup/audit calls, which need the exact identifier. New `RevocationAuditDetails.quoteIfNeeded` (quotes and escapes an embedded `=`/`"`, on top of `sanitize`'s control-character stripping) — plain `sanitize` alone does not stop a value from forging extra `key=value` fields in a non-audit log line the way `AuditServiceImpl.formatValue` already does for the AUDIT sink; CodeQL's continued flagging on this exact call site after an initial `sanitize`-only fix is what surfaced the distinction.
    - **Potential infinite reclaim loop (Copilot, HIGH) in `R2dbcRevocationInstructionInbox.resolveExistingClaim`**: the Java-side freshness check (`claimedAt.isAfter(leaseThreshold)`) and the SQL reclaim condition (`claimed_at < :leaseThreshold`) disagreed at the exact boundary — a row with `claimed_at` equal to the threshold was neither "still fresh" nor "reclaimable", so `reclaimExpired` would update 0 rows and recurse back into `resolveExistingClaim`. Changed the Java-side check to `!claimedAt.isBefore(leaseThreshold)` so the two conditions are now complementary and mutually exclusive, eliminating the gap.
    - **Silent instruction drop under a real multi-replica race (Copilot, found on re-review) in the same method**: `readStatus`'s `.one()` completes empty (not an error) when zero rows match, reachable if a concurrent `release()` — a sibling replica retrying the same redelivered message, AC-09 — deletes the `IN_PROGRESS` row between this method's failed `INSERT ... ON CONFLICT DO NOTHING` and its own `SELECT`. Before this fix, `claim()` itself would complete empty (no `ClaimResult`, no error), and the caller could treat a dropped revocation instruction as silently handled — exactly the failure NFR-R-02 exists to prevent, and reachable specifically in the multi-replica deployment this Story's idempotency design targets. Fixed by retrying `claim()` from scratch (`switchIfEmpty`) when the read comes back empty: the row being gone is the same precondition a fresh claim already knows how to handle.
    - **Log injection (`java/log-injection`) in `AuditServiceImpl.auditSuccess`/`auditFailure`/`auditAttempted`**: `userId`/`resourceType`/`resourceId`/`reason` were interpolated raw, bypassing the exact same escaping (`formatValue`) already applied to `details` map values one parameter over — a gap CodeQL surfaced on the `auditAttempted` line this PR's R1 fix had just touched, but which existed identically in the two sibling methods. All three now route every named field through `formatValue`, not only the details map.
    - **Unbounded recursion in `claim`/`resolveExistingClaim`/`reclaimExpired` (independent code review, MEDIUM)**: the two recovery cycles (lost-race-on-expired-lease, and the vanished-row fix above) re-enter each other only after losing a race to a concurrent claim/release on the same row — not a tight synchronous loop, since each hop is a fresh async DB round-trip, but formally unbounded and undocumented. Added a bounded attempt counter (`MAX_CLAIM_ATTEMPTS = 5`, checked once at `resolveExistingClaim`'s single fan-in point for both cycles) and a new `RevocationInstructionClaimExhaustedException` (unclassified, so retried at the AMQP level like any other unexpected failure) for the pathological case of repeated collisions on one `messageId`.

- **EUD-220 — SBOM CycloneDX and License Gate**: Added CycloneDX 1.6 SBOM generation (`cyclonedxBom`), CI license compliance gate (`license-gate.yml`), and automated SBOM asset attachment to GitHub Releases. The evaluator is vendored at `.github/scripts/license-gate.mjs` with its own `node --test` suite, which the gate workflow runs before evaluating anything: this repository verifies itself without depending on any other one. Free-text upstream license names resolve through a reviewed SPDX equivalence table instead of piling up as expiring exceptions, and the `CODEOWNERS` rules that protect the policy, the exception register and the evaluator sit at the END of the file, because GitHub applies the last matching pattern.
- **EUD-219 — Removal of GPL-3.0 dependency**: the `io.github.novacrypto:Base58` dependency (GPL-3.0 license) has been removed and replaced with a custom `Base58Codec` implementation.

### Fixed

- **EUD-167 (H1, security-high) — `SignDocServiceImpl` never cryptographically verified the signature the QTSP produced**: `verifyAndBuild` only compared the returned payload against the requested one, never the signature, the algorithm, or the certificate chain. Unlike the sibling `signHash` path (`JwsSignHashServiceImpl`), `signDoc` lets the QTSP build the whole JWS header itself, so nothing local could be assumed trustworthy. Demonstrated empirically by two adjacent, already-fixed defects in the sibling path that a real verification step would have caught immediately: #190 (QTSP ECDSA signatures returned in raw DER instead of JOSE R\|\|S, unverifiable by any conformant reader) and #191 (the self-signed trust anchor shipped inside `x5c`, violating HAIP §6.1/§6.1.1). `verifyAndBuild` now also verifies, in order: the algorithm is in a closed allowlist (`ES256/384/512`, `RS256/384/512`, `PS256` — mirrors `JadesHeaderBuilderServiceImpl.mapOidToJwtAlg`'s output set, closing algorithm-confusion attacks); `x5c` is present; the leaf certificate in `x5c` is byte-identical to the certificate `getCredentialInfo` already returned for this exact `credentialId` (the QTSP signed with the credential actually requested, not a substituted one); and the signature verifies cryptographically against that certificate's public key (`ECDSAVerifier`/`RSASSAVerifier`, same pattern already used by `VerifierServiceImpl`). Full X.509 chain-of-trust validation to a root CA and revocation checking (OCSP/CRL) are deliberately out of scope — no trust-anchor infrastructure exists in this codebase yet; tracked as new tech debt (see `docs/EUD-33-entrega-credenciales-delivery/EUD-167/tech-debt.md`, `eudistack-platform-dev`). `SignDocServiceImplTest` rewritten against real, self-signed EC P-256 test certificates (new `testImplementation` on `bcpkix-jdk18on`, needed to build them) instead of a literal placeholder string, with new regression cases for a disallowed algorithm, a missing `x5c`, a certificate that doesn't match `getCredentialInfo`, and a forged signature.

- **EUD-167 (H2, security-medium) — `POST /issuances` idempotency cache allowed replay across organizations of the same tenant**: `IdempotencyFilter`'s cache key was `tenantScope:idempotencyKey`, with no component identifying the calling organization. Two different organizations of the same tenant reusing (or guessing) the same `X-Idempotency-Key` value would collide on the same cache entry, and the second caller received the first caller's cached response verbatim — including a directly-delivered signed credential, which is never persisted anywhere else (EUD-167 finding M3). Found by the retroactive `/code-review` security audit of EUD-167. `IdempotencyFilter` now resolves the caller's organization from the `Authorization` bearer token (`AccessTokenService.getOrganizationId`) and includes it in the cache key (`tenantScope:organizationId:idempotencyKey`); a request whose token cannot be resolved skips idempotency caching entirely rather than risk a wrong key, and is rejected downstream on its own merits regardless.
  - **Follow-up (code review W3, found on re-review): the organization id came from an unverified parse of the raw JWT.** The filter read it straight from the `Authorization` header without checking the signature, safe only because this filter's `@Order` happens to run after Spring Security's chain today — a comment noted the filter "does not depend on its position vs. the auth chain," which was true of the request's authentication but not of this specific read. `IdempotencyFilter` now resolves the organization from the already-authenticated `SecurityContext` (`AccessTokenService.getOrganizationIdFromCurrentSession`, the same pattern `IntakeCallerAuthorizationFilter` already uses) instead of re-parsing the header itself, so the cache key can never be influenced by an unverified token regardless of filter ordering.
- **EUD-167 (TD-05) — bootstrap issuance answered an invalid delivery mode with a generic `500` instead of `400 invalid_request`**: `keepOnlyOid4vciDeliveryModes` threw a plain `IllegalArgumentException`, which has no `@ExceptionHandler` registered anywhere in `IssuanceExceptionHandler` — unlike the authenticated path (`resolveAndValidateDeliveryModes`), which already catches the same case and re-throws `InvalidDeliveryModeException` (mapped to 400). Also found while adding regression coverage: `issueCredentialWithoutAuthorization` called that method as a plain synchronous statement before constructing any `Mono` — safe only by accident, because its one caller (`BootstrapController`) happens to invoke it inside `Mono.deferContextual`. Wrapped the call in `Mono.fromCallable` so the exception always surfaces as a normal reactive error signal regardless of how a future caller invokes this method. New regression tests for a non-OID4VCI-only mode and a completely unknown delivery value.

- **EUD-167 (M1) — a status list entry reserved for a direct issuance was never released if signing or persistence failed afterward**: `performDirectIssuance` reserves the entry before signing (the status pointer has to be embedded in the payload that gets signed), but nothing freed it back when the operation failed downstream — every such failure permanently wasted one status list index for an `issuanceId` nothing would ever reference again. `StatusListProvider`/`StatusListWorkflow` gain `releaseEntry(issuanceId)` (deletes the `status_list_index` row by `issuanceId` — allocation is keyed the same way, so no re-signing of the status list credential is needed); `performDirectIssuance` now releases the entry, best-effort, whenever signing or persistence fails, without ever replacing or masking the original failure (a release failure is logged, not surfaced). New tests at all three layers (`BitstringStatusListProviderTest`, `StatusListWorkflowTest`, `IssuanceWorkflowImplTest`), including a case where the release itself fails and the caller still sees the original signing error.
  - **Follow-up (code review W1, found on re-review): the release above still missed one stage.** `onErrorResume` only wrapped `signCredential → saveIssuance`; `injectCredentialStatus` ran right after `allocateEntry`, outside that resume, so a malformed `enrichedDataSet` there threw past it and leaked the same status-list index M1 set out to stop leaking. `allocateEntry`, the inject step and `signCredential → saveIssuance` are now one chain under a single `onErrorResume`; `releaseStatusListEntryBestEffort`'s delete is a no-op when nothing was allocated, so covering an `allocateEntry` failure too is harmless.
  - **Follow-up (code review W2, found on re-review): `SignDocServiceImpl.buildVerifier` broke H1's closed error contract on a key/algorithm mismatch.** A leaf certificate whose key type disagrees with the JWS algorithm family (e.g. an RSA leaf under an ES256 header) threw `ClassCastException`, and a malformed verifier key or an invalid-Base64 `certInfo.certificates()` entry threw `IllegalArgumentException` — neither was caught by the existing `catch (JOSEException)`, so both surfaced as an unmapped 500 instead of `SignatureProcessingException`. Not a verification bypass (the request still failed either way). Both are now caught and mapped; `SignatureProcessingException` gained a `(message, cause)` constructor to keep the original exception as the cause.

- **`delivery` bounded to letters/comma/whitespace, max 64 chars (tech-debt TD-06).** Blocks a CRLF/control-character value from reaching `DeliveryMode.parse` or the raw `log.error` interpolation in `IssuanceWorkflowImpl` — rejected at the DTO boundary (400) instead. `holder_key` left as-is: its security-relevant part (the `jwk`) is already explicitly size-bounded (`HolderKey.MAX_JWK_NODE_BYTES`, 8 KB) before Nimbus parses it. New `IssuanceRequestValidationTest` + an end-to-end `IssuanceControllerTest` case.

- **`credential_configuration_id`, `email` and `grant_type` bounded at the `IssuanceRequest` DTO boundary (tech-debt TDG-16).** All three only had `@NotBlank` (or nothing, for `grant_type`) — a malformed email or a CRLF/control-character payload in any of the three reached the delivery workflow unrejected. `credential_configuration_id` and `grant_type` get `@Size`/`@Pattern` (closed vocabularies, same style as `delivery`'s existing TD-06 fix); `email` gets `@Email` + `@Size(max=254)` (RFC 5321). `holder_key` was already bounded downstream (`HolderKey.MAX_JWK_NODE_BYTES`, 8 KB, checked before Nimbus parses the JWK) — no change needed there; `payload` remains free-form JSON, protected only indirectly by the 256 KB codec limit, which is accepted as unavoidable for arbitrary credential-subject data. New `IssuanceControllerTest` cases for each of the three fields.

- **`responses[]` no longer emits an empty `body: {}` for an email-only dispatch (code-review B1, follow-up to the entry below).** `CredentialOfferServiceImpl` only builds a `credential_offer_uri` when the requested modes include one that `returnsUri` (`ui` does, `email` alone does not); `IssuanceHttpEnvelopeMapper` was attaching a `ChannelBody` unconditionally for any non-`direct` channel regardless of whether there was a URI to put in it. `body` is now `null` (dropped from the JSON) rather than an uninformative empty object when a channel genuinely has nothing to report. Corrected `EUD-167/acceptance-criteria.md`'s D-6 body-shape section (`eudistack-platform-dev`) to match. New `IssuanceHttpEnvelopeMapperTest`.

- **`email` no longer echoes `credential_offer_uri` in its own `responses[]` item when dispatched alongside `ui` (found after the fix above shipped, reported by Roger Miret).** The B1 fix above still attached the shared offer URI to `email`'s body whenever `ui` was also requested — reasoned at the time as "it does have the URI to report". On reflection the API caller does not need it back through the `email` item: the URI was already embedded and delivered inside the email itself, not returned to the caller through that channel of the response. `email`'s item now never carries a `body`; only `ui`'s does. Corrected `EUD-167/acceptance-criteria.md`'s D-6 body-shape section again to match. `IssuanceHttpEnvelopeMapperTest` updated accordingly.

- **BREAKING — `POST /api/v1/issuances` response body restructured: `responses[]` replaces the flat `signed_credential`/`credential_offer_uri`/`delivery_results` fields (EUD-167 D-6).** D-5 sketched an envelope of `channel`/`status`/`body`-or-`error` per requested delivery channel but never pinned down what `body` contains; this fix makes that explicit and implements it. New shape: `{ "responses": [ { "channel": "direct"|"ui"|"email", "status": <int>, "body": { "signed_credential": "..." } | { "credential_offer_uri": "..." }, "error": { "type", "title", "status", "detail" } } ] }` — `body` only on success (`status: 200`), `error` (RFC 9457) only on failure (`status: 503`, or `504` for a timed-out wallet leg). The line-level HTTP status (200/207/500) logic from the earlier fix in this same section is unchanged; only the body shape changed. `IssuanceHttpEnvelopeMapper` (new, infrastructure layer) projects the untouched internal `IssuanceResponse`/`DeliveryResult` onto the new `ChannelBody`/`ChannelError`/`ChannelResponse`/`IssuanceHttpResponse` DTOs at the controller boundary — `IssuanceWorkflowImpl` itself did not change. No external consumer of the previous shape has shipped yet.

- **EUD-168 (AD-11 superseded by EUD-167 D-6/D-5) — a hybrid issuance whose direct mode failed while the wallet mode dispatched, or vice versa, no longer returns 500/200: it returns `207 Multi-Status`.** AD-11 (2026-08-31) already isolated the direct leg from the wallet leg's `Mono.zip` (a direct failure no longer discards an already-dispatched wallet result), but mapped that outcome to HTTP 500 whenever the *direct* mode failed and to 200 whenever it didn't — decided before EUD-167's D-5 (2026-09-04) fixed the general contract: any mix of a completed channel and a failed one is `207 Multi-Status` (RFC 4918 §11.1/§13), regardless of which channel is which. `IssuanceController.toResponseEntity` now classifies by whether *any* requested channel succeeded/failed instead of singling out the direct mode. Net effect: a wallet-mode failure with the direct mode delivered, previously a silent 200, is now also 207 — the client MUST inspect `delivery_results[]` in both directions. A request where every channel failed (e.g. a wallet-only issuance with the wallet dependency down) is not a mixed outcome and now returns 500 instead of silently 200/202 (this path only reaches the controller when the direct mode was never attempted, so the workflow's own re-raise-on-total-failure guard does not catch it — untested before this fix). See `eudistack-platform-dev`'s `docs/EUD-33-entrega-credenciales-delivery/EUD-167/spec-deltas.md` D-6 for the full reconciliation between the two Stories' decisions.

- **EUD-168 (AD-9) — the merge of EUDISTACK-650 (H-05) silently stopped persisting `holder_cnf`, breaking every Wallet-mode issuance of the two AD-8 exempt machine-credential types**: AD-9 added `holder_cnf` to the `issuance` row so the machine LEARCredential's `cnf` (sourced from the request's `holder_key`, since these types declare no `proof_types_supported` and no key proof will ever arrive) survives from the issuance request to the later, separate request at the OID4VCI Credential Endpoint. EUDISTACK-650 (H-05, merged into this branch afterward) split the domain `Issuance` from its R2DBC persistence model into `IssuanceEntity` + `IssuanceMapper`, and round-tripped every field that existed in `Issuance` at the time — except `holderCnf`, added by this Story on a sibling branch and never back-ported into the new mapper. The domain object still carried a stray, dead `@Column("holder_cnf")` (removed here — H-05 already documents `Issuance` as framework-free) which made the class read as if it were still directly persisted. Net effect: the direct-delivery leg was unaffected (it signs synchronously from the in-memory `cnf`, never reading the row back), but every Wallet-mode (`ui`/`email,ui`) issuance of `learcredential.machine.sd.1`/`learcredential.machine.w3c.3` failed at redemption with `IllegalStateException: Missing cnf (expected kid/jwk/x5c)` (HTTP 500 at `/oid4vci/v1/credential`), confirmed against the persisted rows (`holder_cnf` was `NULL` for every issuance of these types, including the ones that reached `VALID` via the direct leg). Fixed by adding `holder_cnf` to `IssuanceEntity` and wiring both directions of `IssuanceMapper`. `IssuanceEntity`, `IssuanceMapper`, `Issuance`.

- **EUD-168 (FR-11) — a failed direct mode discarded the whole multi-mode response, wallet offer included**: `executeIssuanceForModes` isolated the wallet leg but not the direct one, so a direct failure aborted the `Mono.zip` and the response with it — the operator got a 500 with no indication that the credential offer had already been created and emailed. Inside the wallet leg the same shape existed one level down: a failed email send was propagated as an exception, which marked the `ui` mode failed too and threw away a URI that had been built correctly. Now every declared mode is reported on its own (`delivery_results`), a mode that completed stays reported as completed, and the `credential_offer_uri` of a dispatched wallet mode survives in the body. The HTTP status answers a different question from the body: **5xx when the direct mode failed** (the operator asked for a credential on screen and has none) while the body keeps the per-mode results and the URI; success otherwise. When the direct mode fails and *nothing else* was delivered there is no partial outcome to report, so the original error is re-raised and rendered as its own problem detail rather than flattened into a generic 500. `CredentialOfferResult` gains `emailError` — the offer service reports the failure instead of throwing, and each caller decides: an issuance records it on the `email` mode, while `POST /credential-offer-refresh` (whose only job is that email) still turns it into an error, unchanged. See `docs/EUD-33-entrega-credenciales-delivery/EUD-168/technical-design.md` §3.5 AD-11.

- **EUD-168 — direct delivery signed with `X-Id-Token`, an optional header, so every direct issuance of a profile that does not require it failed with `NullPointerException: token cannot be null`**: `IssuanceController` passed the `X-Id-Token` header as the caller token for the direct delivery mode, which signs inside the issuance request. That header is only required by the VerifiableCertification profile (`requiresIdToken`), so every other type arrived with `null` and died in `BitstringStatusListProvider.allocateEntry`'s precondition — in a hybrid delivery, *after* the wallet offer had already been created and dispatched. A pre-existing defect from EUD-167 (PR #130) that EUD-168 is the first to reach: before the schema ceiling no real credential type was eligible for direct delivery, so the path was never exercised with a profile that requires no `X-Id-Token`. `issueCredential` now takes `idToken` and `bearerToken` as separate parameters — the PDP keeps reading the identity assertion, the direct mode signs with the caller's `Authorization` header (the same token `revocationWorkflow.revoke` already uses in that controller, and the analogue of the OID4VCI access token the wallet modes sign with). See `docs/EUD-33-entrega-credenciales-delivery/EUD-168/technical-design.md` §3.5 AD-10.

- **EUD-168 — the startup invariant read an empty `proof_types_supported`/`cryptographic_binding_methods_supported` as absence rather than as the incoherence EC-01 requires**: a profile declaring `proof_types_supported: {}` alone loaded silently, because the invariant only compared the two OID4VCI fields against each other and an empty object equals absence under that comparison. Added a third, unconditional check that fires independently of that comparison and fails the profile's load, naming the profile and the offending field. `CredentialProfileBindingInvariant`.

- **EUD-168 (`/code-review` remediation) — `holder_key` validation and its binding into the signed credential's `cnf`/`mandatee.id` hardened for the two AD-8 exempt machine-credential types**: earlier hardening validated the JWK content (rejecting private keys, `oct`, and — since this pass — anything but EC P-256) and derived the holder's `did:key` from it, but left two gaps a full audit found: (1) `kid` and `x5c` — meaningful only on the OID4VCI proof path, where a wallet's own key proof backs them — carried no key material this path could verify, yet were accepted for `holder_key` too, unvalidated and unbound; `holder_key` is now required to be the `jwk` form for these two types. (2) The signed `cnf` is now Nimbus's own canonical serialization of the JWK, not the raw request body, so an unrecognized member alongside a structurally valid key no longer rides along into the credential. (3) `DidKeyDerivation` (used on both the direct and wallet-mode signing paths) falls back to a random identifier when it cannot decode a JWK's coordinates — safe on the OID4VCI proof path it was written for (an already-verified key), but reachable here before this pass via a non-P-256 `holder_key`; both paths now discard anything that isn't an actual `did:...` before binding it into `mandatee.id`, on top of the P-256-only restriction that makes the fallback unreachable in practice. (4) A repository failure while looking up the email-delivery recipient could still reach the client as a raw exception message in `delivery_results[].error` (an R2DBC error can name a table/schema, and the schema name is the tenant); it now goes through the same safe constant the email-send step already used. `HolderKey`, `IssuanceWorkflowImpl`, `Oid4VciCredentialWorkflowImpl`, `CredentialOfferServiceImpl`.

- **EUD-168 (TD-09, `/code-review` re-verification, 2026-09-01) — no correlatable signal when a `DidKeyDerivation` fallback silently dropped the `cnf`-`mandatee.id` binding**: `IssuanceWorkflowImpl.holderDidFromCnf` and `Oid4VciCredentialWorkflowImpl.resolveHolderDid` already discarded a derived holder DID that wasn't `did:...`-prefixed (the guard from the entry above), but the only trace left behind was `DidKeyDerivation`'s own operational `log.warn` about the decode failure — nothing naming the consequence, and indistinguishable from a routine WARN. Both call sites now emit a dedicated `AuditService.auditFailure` event (`credential.holder_did.derivation_fallback`) carrying `processId`/`issuanceId`, best-effort (a broken audit channel never fails an issuance that would otherwise succeed). D1/D2's fixed-length coordinate canonicalization (`HolderKey.validateAndCanonicalizeJwk`) already make this branch unreachable for a `holder_key` that went through validation — this is defensive observability for a future Nimbus version or a second, unvalidated caller of `DidKeyDerivation`, not a functional change. See `docs/EUD-33-entrega-credenciales-delivery/EUD-168/tech-debt.md` TD-09.

- **EUD-168 (TD-07) — the schema delivery ceiling had unit coverage but no end-to-end test against the real HTTP endpoint, and the fail-fast startup invariant had never been exercised against the real vendored `legacy/` profiles**: closes the gap flagged back in `[3.6.x] Fixed - 2026-07-30` (`IssuanceController_IT` postponed) and tracked since as TD-07. New `DirectDeliveryCeilingTest` (`issuance/infrastructure/it`, despite the package name a plain `*Test`, no Testcontainers) drives `POST /api/v1/issuances` through a hand-wired `IssuanceController`/`IssuanceWorkflowImpl` with `SchemaDeliveryCeiling` and `CredentialProfileRegistry` real (loaded from the classpath fixture) and only the true I/O boundaries — signing, status list reservation, persistence, the Wallet offer trigger — mocked: a `direct` request for a bound type never reaches any of those four mocks (AC-03), the 409 body is the real, actionable one produced by `SchemaDeliveryCeiling`/`IssuanceExceptionHandler` (ES-03), and an unknown delivery mode is rejected `400 invalid_request` before the ceiling is even evaluated (ES-01). `CredentialProfileRegistryTest` gains `shouldLoadTheThirteenRealVendoredProfilesWithoutViolatingTheInvariant`, pointing a real `PathMatchingResourcePatternResolver` at the vendored `dev-tools/credentials/profiles` copy (not the classpath fixture the rest of the file uses) to confirm all 13 real profiles — 7 current plus the 6 under `legacy/` — load without tripping `CredentialProfileBindingInvariant` (EC-07). See `docs/EUD-33-entrega-credenciales-delivery/EUD-168/tech-debt.md` TD-07.

- **EUD-168 (D-4, doc-only) — `V12__Add_holder_cnf_to_issuance.sql`'s header comment still described `holder_cnf` as accepting `{"jwk"|"kid"|"x5c": ...}` and named the route `POST /v1/issuances`**: both were stale — `HolderKey.fromJson` has required the bare `jwk` member since `c2086cc3`/`0599055a` (F1a/D3, `kid`/`x5c` dropped as unverifiable on this path), and the route has always been `/api/v1/issuances`. Comment-only, no behavior change.

- **Employee v4 credentials could be issued with fields outside the `mandatee`/`mandator` schema**: the shared JSON schema (`learcredential.employee.w3c.4.json`, vendored here from `eudistack-platform-dev`) allowed `additionalProperties` on `mandate.mandatee`/`mandate.mandator`, so `PayloadSchemaValidatorImpl` let through payloads with misnamed or extra fields (e.g. `mandator.emailAddress` instead of `mandator.email`). This is a regression from the `LEARCredentialEmployee` typed-DTO removal (dynamic-parsing migration) — the same defect was fixed once in the old typed model and reopened when that guardrail was replaced by schema validation. Tightened to `additionalProperties: false` and added `mandatee.id`/`mandator.id` (already used in practice, previously undeclared) to `properties`. Added `PayloadSchemaValidatorImplTest` (none existed for this validator before).
- **Grant Type constant correction**: Corrected the `PRE_AUTHORIZATION_CODE` constant to `PRE_AUTHORIZED_CODE` to match the OIDC4VCI standard value `pre-authorized_code`, improving compatibility with the OIDC4VCI ecosystem.
- **Unit test refactoring**: Cleaned up redundant `eq()` argument matchers in various workflow implementation tests (`IssuanceWorkflowImplTest`, `CredentialOfferRefreshWorkflowImplTest`), improving test code readability.
- **EUD-215 — `/oid4vci/v1/notification` rejected every spec-conformant call with `400`**: OID4VCI 1.0 FINAL §11.1 names the request fields `notification_id`/`event_description` (snake_case), but `NotificationRequest` had no `@JsonProperty` mapping — Jackson only matched the literal Java field name (`notificationId`), so a conformant request deserialized it as `null`, failing `@NotBlank` validation with `400`. Caught by the OIDF conformance suite's `oid4vci-1_0-issuer-happy-flow` test (`OID4VCI-1FINAL-11.2 EnsureHttpStatusCodeIs2xx`). Went unnoticed because our own Wallet PWA sent the same non-conformant camelCase key this record always expected (companion fix in `eudistack-core-wallet-pwa`). Added `@JsonProperty` for the spec-correct snake_case keys, plus `@JsonAlias` for the old camelCase keys so an un-updated wallet build doesn't suddenly start failing.
- **EUD-215 — the Token Status List (`draft-ietf-oauth-status-list`) `lst` claim used the wrong compression, undecodable by any conformant reader**: `TokenStatusListCredentialFactory.buildUnsigned` reused `encodedList` (the shared bitstring storage format — multibase + base64url + **GZIP**, RFC 1952) as-is for the `lst` claim. §4.1 of the draft mandates "DEFLATE [RFC1951] with the ZLIB [RFC1950] data format" — raw DEFLATE inside the 2-byte zlib header + Adler-32 trailer, which is neither GZIP nor bare RFC 1951. Caught by the OIDF conformance suite's `oid4vci-1_0-issuer-happy-flow` test (`OTSL-6.2 CheckCredentialStatus`: `DataFormatException: incorrect header check`). Now decodes back to the raw bitstring (`BitstringEncoder`) and re-compresses with zlib-framed DEFLATE (`new Deflater(BEST_COMPRESSION)`, i.e. `nowrap=false`) before base64url-encoding — the W3C Bitstring Status List JWT (which does use GZIP) is unaffected, it still reads `encodedList` directly. A first attempt at this fix went to header-less DEFLATE (`nowrap=true`), which reproduced the exact same `incorrect header check` on the reader side; the accompanying test now inflates with the default `Inflater` (zlib) rather than `new Inflater(true)`, which accepted both framings and masked the bug.
- **EUD-215 — both status list endpoints served any list regardless of its format, so a wallet following `status.status_list.uri` got a W3C VC it could not decode**: `/token/v1/credentials/status/{id}` (`application/statuslist+jwt`) and `/w3c/v1/credentials/status/{id}` (`application/vc+jwt`) read the same `status_list` table, and `getSignedStatusListCredential` returned the stored blob without consulting the row's `format`. On STG, `GET /issuer/token/v1/credentials/status/2` answered `200` with a `Content-Type: application/statuslist+jwt` carrying a `BitstringStatusListCredential` (`typ: vc+jwt`) — byte-identical to what the W3C endpoint served for the same id. Caught by `OTSL-6.2 CheckCredentialStatus`. A list is now only reachable through the endpoint matching its own format; a mismatch is a `404` (`StatusListNotFoundException`), never a `200` under the wrong media type.
- **EUD-215 — an issuance whose status list entry was already allocated on a list of another format got a status reference that could not resolve**: `BitstringStatusListProvider.findExistingAllocation` looked the allocation up by `issuance_id` and then built the entry URL from the *requested* format, ignoring the format of the list the index actually sits on — producing a `/token/v1/...` URI pointing at a `bitstring_vc` list. Now verifies the stored list first and fails with the new `StatusListFormatMismatchException` instead of emitting a credential whose status is unresolvable.
- **EUD-215 — `/oid4vci/v1/credential` derived the credential format from the stored issuance row instead of the profile, silently downgrading SD-JWT issuance**: `Oid4VciCredentialWorkflowImpl.enrichAndSign` read `proc.getCredentialFormat()` (falling back to `jwt_vc_json`), but the wallet asks by `credential_configuration_id` and the Credential Issuer Metadata advertises `profile.format()` for it — so the profile is the authority. An offer row written before its profile carried a format, or before that profile moved to `dc+sd-jwt`, kept `credential_format` NULL or `jwt_vc_json` and took the whole chain down the W3C branch: `BITSTRING_VC` for the status list allocation instead of `TOKEN_JWT`, and a W3C `credentialStatus` object instead of `status.status_list` inside an SD-JWT VC. Matches the observed STG state, where the `sandbox` tenant has only `bitstring_vc` lists (ids 1–2, nothing above) despite `eu.europa.ec.eudi.pid.1` being published as `dc+sd-jwt`. The profile now wins, with a `WARN` when the stored row disagrees.
- **EUD-215 — `/oauth/token` rejected a missing/invalid PKCE `code_verifier` with `invalid_request` instead of the `invalid_grant` RFC 7636 §4.6 mandates**: a prior fix (EUD-215, PKCE/DPoP error shape) caught `PkceVerifier`'s and `DpopValidationService`'s `IllegalArgumentException`s in one shared `try/catch` and mapped both to `OAuthTokenException.invalidRequest(...)` — correct for a missing/invalid DPoP proof, but RFC 7636 §4.6 specifically requires `invalid_grant` for a `code_verifier` that fails PKCE verification. Caught by the OIDF conformance suite's `fapi2-security-profile-final-ensure-pkce-code-verifier-required` test (`CheckErrorFromTokenEndpointResponseErrorInvalidGrant`: got `invalid_request`, expected `invalid_grant`). Split `TokenServiceImpl.validateAndBuildAuthCodeToken`'s single combined `try/catch` into two separate ones — PKCE failures now map to `OAuthTokenException.invalidGrant(...)`, DPoP failures keep `invalidRequest(...)`.
- **EUD-215 — `/oauth/par` silently accepted a pushed authorization request that itself carried a `request_uri` parameter**: RFC 9126 §4 defines `request_uri` as the PAR endpoint's own *response* value — it must never be accepted as an *input* of the pushed request. `PushedAuthorizationRequest` had no field for it, so Spring's form binder silently dropped the parameter and `ParServiceImpl` never knew it was present, returning a normal `201` instead of rejecting the request. Caught by the OIDF conformance suite's `fapi2-security-profile-final-par-authorization-request-containing-request_uri-form-param` test. Added the field (bound only for detection, never otherwise read) and an explicit check rejecting with `OAuthTokenException.invalidRequest(...)` (`400 invalid_request`) when present, alongside the existing `response_type`/`redirect_uri`/PKCE checks.
- **EUD-215 — `/oauth/token` returned our internal Problem-Details body instead of the RFC 6749 §5.2 `{error, error_description}` shape when PKCE or DPoP validation failed on an `authorization_code` grant**: `TokenServiceImpl.validateAndBuildAuthCodeToken` called `PkceVerifier.verifyS256` and `DpopValidationService.validate` directly — both raise plain `IllegalArgumentException` on failure (e.g. `"Missing DPoP proof"`), which `Oidc4vciExceptionHandler`'s generic handler maps to `GlobalErrorMessage` (`{type, title, status, detail, instance}`, no `error` field) instead of `OAuthErrorResponse`. Caught by the OIDF conformance suite's `fapi2-security-profile-final-ensure-holder-of-key-required` test (`CheckTokenEndpointReturnedInvalidRequestGrantOrDPopProofError`: the response was a `400` but had no `error` field to check). Same gap `ParServiceImpl` and `AuthorizationServiceImpl` already had fixed for their own PKCE/DPoP/response_type checks — both calls are now wrapped in a `try/catch` translating `IllegalArgumentException` into `OAuthTokenException.invalidRequest(e.getMessage())` (`400 invalid_request`). PKCE failures had the identical defect (confirmed via a pre-existing unit test that asserted the *wrong*, unwrapped behavior) but no conformance test had caught it yet — fixed alongside DPoP rather than leaving a known-identical gap for a future test to rediscover.
- **EUD-215 — `/oid4vci/v1/authorize` accepted authorization requests that skipped PAR entirely, despite the Issuer advertising `require_pushed_authorization_requests: true`**: `AuthorizationServiceImpl.authorize` only used `request_uri` to decide *how* to process the request (via `pushAuthorizationRequestAuthorization` vs `processDirectAuthorization`) — it never checked whether PAR was actually required before falling back to the direct path, so a client could bypass the Pushed Authorization Request step by hitting `/oid4vci/v1/authorize` with plain query parameters, contradicting the Issuer's own metadata (RFC 9126 §5: an AS that requires PAR MUST reject a non-PAR authorization request). Caught by the OIDF conformance suite's `fapi2-security-profile-final-ensure-unsigned-authorization-request-without-using-par-fails` test — a direct request without `request_uri` was accepted and redirected back with a valid code instead of being rejected. Now `authorize` rejects with `OAuthTokenException.invalidRequest("Pushed Authorization Request is required")` (`400 invalid_request`) before ever reaching `processDirectAuthorization`, whenever the profile's `authorizationCode().requirePar()` is `true`. **Copilot review finding:** the new check's `OAuthTokenException` shape clashed with `AuthorizationServiceImpl`'s pre-existing `response_type`/PKCE/invalid-`request_uri` checks, which still threw plain `IllegalArgumentException` — mapped by `Oidc4vciExceptionHandler` to a different body (`GlobalErrorMessage` instead of `OAuthErrorResponse`), so `/oid4vci/v1/authorize` returned an inconsistent error schema depending on which validation failed. Converted the remaining three throw sites to `OAuthTokenException.invalidRequest(...)` too, matching the same standardization `ParServiceImpl` already went through earlier in this Story (see the `redirect_uri` entry below).
- **EUD-215 — `/oid4vci/v1/par` accepted an authorization request missing `redirect_uri`, which then crashed `/oid4vci/v1/authorize` with a `500`**: `PushedAuthorizationRequest` has no bean-validation constraint on `redirect_uri` (it is legitimately absent from other grant shapes) and `ParServiceImpl.pushAuthorizationRequest` never checked for it explicitly, so a PAR request without one was accepted with `201`. The missing value only surfaced downstream, once `/oid4vci/v1/authorize` redeemed the PAR and `AuthorizationServiceImpl.buildRedirectUri` called `new StringBuilder(redirectUri)` with a `null` — an uncaught `NullPointerException` instead of a clean rejection. Caught by the OIDF conformance suite's `fapi2-security-profile-final-ensure-request-object-without-redirect-uri-fails` test, which requires the request to fail with `invalid_request` at the PAR endpoint (the only automatable one of the test's three accepted outcomes — the other two need a manually uploaded screenshot of an error page or a redirect to a pre-registered `redirect_uri`, neither of which this Issuer implements). Added an explicit `redirect_uri` check to `ParServiceImpl`, alongside the existing `response_type`/PKCE checks, rejecting with `OAuthTokenException.invalidRequest("redirect_uri is required")` (`400 invalid_request`) before the request is ever stored.
- **EUD-215 — `/token` crashed with a `500` on an `authorization_code` grant whose code has no `issuer_state`**: `issuer_state` is OPTIONAL at the PAR/authorize level (RFC 9126 / OID4VCI 1.0) — a wallet-initiated authorization request never sends one — but `TokenServiceImpl.validateAndBuildAuthCodeToken` unconditionally called `issuerStateCacheStore.get(codeData.issuerState())` to resolve the `issuanceId` an access token is bound to. Guava's `Cache.getIfPresent` throws `NullPointerException` on a `null` key, which the generic catch-all turned into an opaque `500 "An unexpected error occurred"` instead of a proper OAuth2 error. Caught by the OIDF conformance suite's `fapi2-security-profile-final-happy-flow` test. Now checked explicitly before the cache lookup and rejected with `OAuthTokenException.invalidGrant(...)` (`400 invalid_grant`) — this Issuer can only complete an `authorization_code` exchange for a code tied to an Issuer-initiated credential offer, so a missing `issuer_state` is unusable here even though the parameter itself is spec-optional. `TokenServiceImplAuthCodeTest` already covered the `authorization_code` grant's happy paths (PKCE, DPoP) and other failure modes (invalid code, redirect_uri mismatch, PKCE failure); none exercised a code with no `issuer_state`, so this adds that regression case to the same class.
- **EUD-215 — `/credential` failed to parse a request using the `credential_identifier` addressing mode, returning a generic body with no `error` field**: OID4VCI 1.0 §8.2 defines `credential_configuration_id` and `credential_identifier` as mutually exclusive ways to identify the requested Credential — `credential_identifier` is used only when the Token Response returned `authorization_details` with `credential_identifiers`, which this Issuer never does (only the scope-based flow is implemented). `CredentialRequest` had no `credential_identifier` field at all and marked `credential_configuration_id` as JSON `required = true` unconditionally, so a request using `credential_identifier` failed Jackson deserialization outright (`400 "Failed to read HTTP message"`, no `error` field) instead of being recognized and cleanly rejected. Caught by the OIDF conformance suite's `oid4vci-1_0-issuer-fail-unknown-credential-identifier` test. `credential_identifier` is now a recognized (nullable) field; since this Issuer can never resolve one, its mere presence is rejected with a new `UnknownCredentialIdentifierException` → `error="unknown_credential_identifier"` (OID4VCI 1.0 §8.3.1.2), checked before and independently of the `credential_configuration_id` guards below.
- **EUD-215 — `/credential` issued a credential for an unknown or mismatched `credential_configuration_id`, ignoring the request entirely**: `Oid4VciCredentialWorkflowImpl` computed whether the requested `credential_configuration_id` was registered (`knownRequestedConfigurationId`) but only ever used the result to decide what to log — the actual issuance always proceeded using `Issuance.getCredentialType()`, never checking it against what the client asked for. A request with a completely made-up `credential_configuration_id` got `200 OK` with a real, validly-signed credential; a request naming a *different but valid* configuration than the one the Issuance/token was actually authorized for (e.g. asking for PID with a LEAR Employee token) fared no better. Caught by the OIDF conformance suite's `oid4vci-1_0-issuer-fail-unknown-credential-configuration` test. Now rejects both cases with `UnknownCredentialConfigurationException`, mapped by a new `Oidc4vciExceptionHandler` entry (scoped override of the `SharedExceptionHandler` version used by the backoffice credential catalog) to `error="unknown_credential_configuration"` — the exact code OID4VCI 1.0 §8.3.1.2 defines for this case (an earlier version of this fix used `unsupported_credential_type`, not a recognized code at all, flagged by the conformance suite as non-standard). The unknown case is rejected before the Issuance is even loaded; the mismatch case only after, since it needs the Issuance's own type to compare against.
- **EUD-215 — `/credential` proof errors used our internal Problem-Details body instead of the OID4VCI 1.0 §8.3.2 `{error, error_description, c_nonce, c_nonce_expires_in}` shape**: `InvalidOrMissingProofException`/`ProofValidationException` were mapped to our internal `GlobalErrorMessage` (`type`/`title`/`detail`/`instance`, no `error` field at all); `ProofValidationException` didn't even issue a fresh `c_nonce`. Caught by the OIDF conformance suite's `oid4vci-1_0-issuer-fail-missing-proof` test (`VCIValidateCredentialErrorResponse`: required field `error` missing). New `CredentialErrorResponse` record backs both handlers now, mapping to `error="invalid_proof"` per spec and always including a fresh nonce. `/credential`'s error shape was explicitly called out as untouched in the PAR error-shape fix below — this closes that gap.
- **EUD-215 — client attestation JWTs missing the `sub` claim were silently accepted**: `ClientAttestationValidationService` extracted `client_id` from the WIA's `sub` claim but never checked it was present — with `sub` absent, `clientId` ended up `null` and validation continued anyway, so `PAR` returned `201 CREATED` with a `request_uri` instead of rejecting the request. Per `draft-ietf-oauth-attestation-based-client-auth`, `sub` identifies the OAuth client and is required. Caught by the OIDF conformance suite's `oid4vci-1_0-issuer-fail-client-attestation-no-sub` test. Now throws `IllegalArgumentException("Client Attestation JWT missing sub claim")` when `sub` is null/blank, which the existing PAR error mapping already turns into a proper `invalid_client` OAuth2 error.
- **EUD-215 — `/credential` accepted a DPoP-bound access token without checking the DPoP proof matches the key it was bound to**: `dpopValidationService.validate(...)` was only ever invoked from `/par` and `/token` — never from `/credential`, the endpoint that actually returns the credential. A stolen DPoP-typed access token could be replayed with any key (or none) to fetch a credential, defeating DPoP's sender-constraining purpose at the one endpoint where it matters most. Caught by the OIDF conformance suite's `oid4vci-1_0-issuer-happy-flow-multiple-clients` test ("Try Client1's DPoP key with Client2's access token" expected 400-499, got 200 with a signed credential in the body). `AccessTokenContext` now carries the token's `cnf.jkt` (extracted in `AccessTokenServiceImpl`); `CredentialController` reads the `DPoP` header and, when the resolved token is DPoP-bound, validates the proof and rejects (401, reusing `InvalidTokenException`) if it's missing or its key thumbprint doesn't match `cnf.jkt`. Tokens without `cnf.jkt` (DPoP not required for the tenant profile) are unaffected.
- **EUD-215 — PAR error responses used our internal Problem-Details-style body instead of the RFC 6749 §5.2 `{error, error_description}` shape RFC 9126 §2.3 requires**: the `IllegalArgumentException` → 400 mapping added for PAR (see below) fixed the status code but not the body shape — `/token` already had a proper `OAuthTokenException` → `OAuthErrorResponse` path for this, but `ParServiceImpl` still threw raw `IllegalArgumentException`, which the generic handler serializes as our own `GlobalErrorMessage` (no `error` field at all). Caught by the OIDF conformance suite's `oid4vci-1_0-issuer-fail-invalid-client-attestation-signature` test (`CheckErrorFromParEndpointResponseErrorInvalidClientOrInvalidRequestOrInvalidClientAttestation`: 400 status was correct, but the required `error` field was absent). `ParServiceImpl` now throws `OAuthTokenException` (reusing the existing `/token` infrastructure) instead of `IllegalArgumentException`: `invalid_request` for response_type/PKCE/DPoP-proof failures, `invalid_client` for client attestation failures. `/credential`'s own error shape is untouched — this is scoped to the two OAuth2 endpoints (PAR, token) that RFC 6749 §5.2 governs.
- **EUD-215 — authorization codes did not meet the minimum entropy required by RFC 6749 §10.10 / RFC 6819 §5.1.4.2-2**: `AuthorizationServiceImpl` generated the `code` via `Utils.generateCustomNonce()`, which derives from `UUID.randomUUID()` — a version-4 UUID has 6 fixed version/variant bits out of its 128, so only 122 bits are actually random, and the OIDF conformance suite's Shannon-entropy check measured this short of its threshold (94.1 vs 96.0 required) on a live sample. Added a dedicated `Utils.generateSecureAuthorizationCode()` (32 bytes straight from `SecureRandom`, base64url-encoded) used only for the authorization code; `generateCustomNonce()` is untouched and still backs the credential offer id and pre-authorized code, which weren't flagged and didn't need the change.
- **EUD-215 — `/credential` rejected OID4VCI 1.0 Final requests with `400 Failed to read HTTP message`**: `CredentialRequest` required a top-level `format` field and only recognized the singular `proof`, both from an earlier draft of the spec. Per §8.2, `format` is no longer required once `credential_configuration_id` is present (the format is resolved from the referenced metadata entry), and the Final request shape uses `proofs` (plural, an object mapping proof type to a non-empty array — batch-issuance capable) instead of a single `proof` object. Caught by the OIDF conformance suite's `oid4vci-1_0-issuer-happy-flow` test, which sends exactly this Final-shaped request. Made `format` optional and added a new `proofs` field (`Proofs.java`); `Oid4VciCredentialWorkflowImpl.extractFirstJwtProof(...)` now prefers `proofs[0]` when present, falling back to the legacy singular `proof`. The singular form is kept deliberately, not as a stopgap: `eudistack-core-wallet-pwa`'s `CredentialRequest.ts` still sends the older `format` + singular `proof` shape on its pre-authorized-code + PIN flow, and that path is explicitly called out as a critical path not to break — this is additive support for both client generations, not a temporary hack.
- **EUD-215 — PAR endpoint required a `DPoP` header, rejecting spec-compliant requests that defer proof-of-possession to `/token`**: per RFC 9449 §10.1, DPoP binding at the Pushed Authorization Request endpoint is optional — a client may send neither `dpop_jkt` nor a `DPoP` header there and instead bind the key on the token request only. `ParServiceImpl` unconditionally required `DPoP` whenever the tenant profile had `requireDpop` enabled, rejecting the OIDF conformance suite's (spec-compliant) request that omitted it. Now `DpopValidationService.validate(...)` is only invoked when a `DPoP` header is actually present; `requireDpop` still governs enforcement at the token endpoint.
- **EUD-215 — PAR/token/credential endpoints returned `500 Internal Server Error` instead of a `400` OAuth error on invalid client input**: `ParServiceImpl`, `DpopValidationService`, `ClientAttestationValidationService` and `PkceVerifier` raise plain `IllegalArgumentException` for malformed requests (missing DPoP proof, invalid client attestation, PKCE mismatch...), but neither `@RestControllerAdvice` mapped that type — it fell through to the generic catch-all 500 handler. Caught by the OIDF conformance suite's `oid4vci-1_0-issuer-happy-flow` test, which expects a `400` response per RFC 9126 §2.2–2.4 for a bad Pushed Authorization Request. Added an `IllegalArgumentException` handler to `Oidc4vciExceptionHandler`, scoped via `@RestControllerAdvice(basePackages = "...oidc4vci.infrastructure.controller")` so it only reclassifies this exception for the OID4VCI protocol endpoints — `IllegalArgumentException` thrown elsewhere in the app (signing, status list, tenant config...) is unaffected and still surfaces as a 500.
- **EUD-215 — Authorization Server metadata missing required client attestation signing algorithm fields (OAuth 2.0 Attestation-Based Client Authentication §10.1)**: `token_endpoint_auth_methods_supported` advertises `attest_jwt_client_auth` by default, which requires also declaring `client_attestation_signing_alg_values_supported` and `client_attestation_pop_signing_alg_values_supported` — neither existed on `AuthorizationServerMetadata`. Caught by the OIDF conformance suite's issuer metadata test for EUD-215, right after the matching well-known routing/security fix landed. Both new fields added to the record and populated with `["ES256"]` in `AuthorizationServerMetadataServiceImpl`, only when `clientAuthMethod` is `attest_jwt_client_auth` (stay `null`/omitted otherwise, e.g. for `"none"`).
- **EUD-215 — well-known metadata endpoints rejected `Accept: application/jwt` with 406, then 500, instead of degrading to plain JSON**: signed metadata (OID4VCI 1.0 §12.2.3) is optional and not implemented; the conformance suite's `-signed` test module expects a normal response it can inspect (and then skip its signed-only assertions on), not a hard rejection. Adding `MediaType.ALL_VALUE` alongside `APPLICATION_JSON_VALUE` to `produces` fixed route matching (no more 406) but Spring still tried to negotiate the response's `Content-Type` against the requested `Accept` during the write phase, and since no converter can serialize a Java record as `application/jwt`, that failed with `HttpMessageNotWritableException` → 500. `CredentialIssuerMetadataController` and `AuthorizationServerMetadataController` now return `Mono<ResponseEntity<T>>` with an explicit `.contentType(MediaType.APPLICATION_JSON)`, which Spring treats as authoritative and writes unconditionally — the plain JSON body is now actually served regardless of the requested `Accept`. Implementing real signed metadata (own local signing key + JWKS exposure, separate from the remote QTSP/CSC pipeline used for credentials) is deliberately deferred as its own future scope, not part of this Story.

- **EUD-215 — well-known metadata endpoints now accept the issuer's own path as a suffix (OID4VCI 1.0 §12.2.2)**: a compliant client derives the metadata URL by inserting the well-known path *before* the issuer's own path when the `credential_issuer` identifier has one (e.g. `/.well-known/openid-credential-issuer/issuer` for an issuer at `https://host/issuer`), not by appending it after. `SecurityConfig`'s `permitAll()` list and both metadata controllers (`CredentialIssuerMetadataController`, `AuthorizationServerMetadataController`) only ever matched the bare `/.well-known/openid-credential-issuer` form, so a spec-compliant request landed on a `401 Not Authenticated` — the broader `/.well-known/**` `securityMatcher` still claimed it before `authorizeExchange` rejected it for lacking an exact-path match. Confirmed against the real OIDF conformance suite run for EUD-215, right after the matching CloudFront/ALB routing fix landed in `eudistack-platform-iac` (the suite got past the routing 403 only to hit this 401 next). New `*_WELL_KNOWN_WILDCARD_PATH` constants (`EndpointsConstants`, same naming pattern as `ISSUANCES_PATH`/`ISSUANCES_WILDCARD_PATH`) added alongside the existing bare-path ones rather than editing them in place — those are also used to build literal request URLs in `SecurityConfigTest`, where appending `/**` would have produced a broken literal path instead of a pattern. Covers both well-known endpoints (credential issuer metadata, and authorization server metadata under both its RFC 8414 and legacy OID4VCI paths).

- **Legacy credential type names no longer break id_token validation on the certification policy**: issuing `gx.labelcredential.w3c.2` failed with `400 invalid_credential_format` — `No profile found for credential type: LEARCredentialEmployee` — whenever the `X-ID-Token` carried a legacy DOME LEAR Credential Employee. `RequireCertificationIssuanceRule` re-derives the credential type from the `type` array of the VC embedded in the id_token's `vc_json` claim, and `DynamicCredentialParser` looked that value up **only** through `CredentialProfileRegistry.getByConfigurationId`. Modern profiles encode the configuration id inside `credential_definition.type`, so that lookup coincided by construction; legacy credentials carry a human-readable type (`LEARCredentialEmployee`) that exists only in the credential-type index.
  - `CredentialProfileRegistry.resolveProfile(String)`: single resolution entry point that tries the configuration-id index and falls back to the credential-type index. `DynamicCredentialParser.parse` and `PolicyContextFactory.resolveProfile` now both go through it, removing the asymmetry that left the access-token path tolerant (it already had the fallback) and the id_token path brittle (it did not).
  - No behavioural change on the access-token path: `PolicyContextFactory` keeps the same two-step lookup it already performed, delegated instead of duplicated.
  - Ambiguity left as-is deliberately: `learcredential.employee.w3c.2` and `w3c.3` share the `LEARCredentialEmployee` type, so the credential-type index keeps whichever profile loads first and logs `Multiple profiles share credential type`. Harmless today — both declare an identical `policy_extraction` — and only worth revisiting if two profiles sharing a type ever diverge in `policy_extraction`, `validation` or `issuance_policy`.
  - Known remaining gap (not addressed here): the certification rule still needs to resolve a profile just to learn the `policy_extraction.powers_path`, so any credential whose `type` is absent from the registry keeps failing the same way, even though the verifier already publishes the powers as a top-level `power` claim in the same signed id_token.
  - Tests: `CredentialProfileRegistryTest` (resolution by configuration id, by legacy type name, `null` for unknown identifiers), `DynamicCredentialParserTest` (new — legacy and modern `type` arrays, missing and empty `type`, power extraction through `policy_extraction`).


### Added - 05-08-2026

- **OTLP log export to OpenObserve**: logs now flow through the same OTel Collector pipeline already used for traces/metrics, so `business.issuance.credential` and every other INFO+ log line become queryable by SQL in OpenObserve instead of living only as plain text in CloudWatch. New `MaskingOpenTelemetryAppender` (`shared/infrastructure/config/logging`, extends `io.opentelemetry.instrumentation.logback.appender.v1_0.OpenTelemetryAppender`) wraps every `ILoggingEvent` (`DelegatingLoggingEvent`, new) to mask the rendered message and every MDC value through `MaskingPatternLayout.mask` before export — the OTel appender reads the raw event, bypassing the `MaskingPatternLayout`/`MaskingJsonGeneratorDecorator` the console appenders use, so redaction has to happen here or JWTs/emails/tokens would reach OpenObserve unmasked. MDC values are re-assembled as `"key=value"` before masking, because `MaskingPatternLayout`'s sensitive-key patterns (`tx_code`, `access_token`, `password`, `client_secret`, `secret`, …) only fire when key and value appear together in one string — an MDC map hands them over as separate entries. New `OpenTelemetryAppenderInitializer` (`@Component implements InitializingBean`) calls `OpenTelemetryAppender.install(openTelemetry)` on startup — Logback initializes before the Spring context, so the appender has no SDK to export to until this runs. Wired via `management.otlp.logging.{endpoint,transport,export.enabled}` (new `MANAGEMENT_OTLP_LOGGING_EXPORT_ENABLED`/`MANAGEMENT_OTLP_LOGGING_TRANSPORT` env vars, defaulting to off so local runs/tests never attempt export), reusing the existing `OTEL_COLLECTOR_GRPC_URL` — no new SSM parameter, IAM change, or security group rule needed. New `OTLP` appender in `logback-spring.xml`, referenced from `<root>` in both `springProfile` branches, gated at INFO via a `ThresholdFilter` — STG runs `es.in2.issuer` at DEBUG and shipping that volume to OpenObserve is pure S3 cost with no signal. Both new classes added to `ArchUnitTest`'s unreferenced-class whitelist (`MaskingOpenTelemetryAppender` is referenced only by class name from `logback-spring.xml`; `OpenTelemetryAppenderInitializer` is a Spring-managed bean discovered via component scanning). Tests: `MaskingOpenTelemetryAppenderTest` (new), covering JWT/email masking in the message, key-name-only secrets in MDC (validates the key=value re-assembly), non-sensitive MDC passthrough, and `getArgumentArray()` nulled out so no downstream consumer re-renders the unmasked original.

## [3.6.27] - 2026-08-04

### Added

- **EUD-170 — Trace the delivery mode applied per issuance (FR-10, NFR-O-01, NFR-S-02)**: hardens the delivery audit trail that EUD-167/168/169 already partially emitted, so every issuance leaves a complete, consistent, PII-safe trace of *how* it was delivered.
  - `DeliveryTrace` (new, `issuance/domain/model`): immutable, PII-safe-by-construction aggregate of `Set<DeliveryResult>` + `tenantId` + `processId`; stable event name `credential.delivered`; rejects a blank tenant/processId or empty results at construction time; `hasFailure()` decides audit severity.
  - `RecipientPseudonymizer` (new, `shared/domain/util`): HMAC-SHA256 hash of a recipient identifier salted with the tenant id, per AD-2 (data minimization by default — omit the recipient; pseudonymize only if correlation is ever required). Not wired to any caller yet — nothing currently needs recipient correlation.
  - `AuditService.auditDelivery(DeliveryTrace)` (new port method) / `AuditServiceImpl.auditDelivery` (adapter): emits a structured `AUDIT` log line (`event=credential.delivered tenant.id=... processId=... results=...`) at `INFO` when every mode delivered, `WARN` when any mode failed; wrapped in try/catch so a broken audit channel is logged locally and never propagates (ES-03/ES-04).
  - `IssuanceWorkflowImpl#issueCredential`: now fails closed with a new `TenantNotResolvedException` (403) *before* validating, building or delivering anything when the Reactor context carries no tenant — previously the operation completed anyway and just omitted the tenant field (AC-05/ES-02). Replaces the previous `auditSuccess("credential.issued", ...)`/`auditFailure("credential.issue.failed", ...)` calls with `auditDelivery(DeliveryTrace)` in both the success and error paths; a partial hybrid failure (e.g. wallet leg fails, direct leg delivers) still completes the `Mono` successfully but is now correctly traced as a failure (`WARN`) via `DeliveryTrace.hasFailure()`, since `performOid4VciIssuanceResilient` already absorbs the wallet error into a `FAILED` `DeliveryResult` rather than erroring the chain.
  - `IssuanceMetrics#recordSuccess`/`recordError`: added the canonical `tenant.id` tag (`conv-observability.md` §3) alongside the pre-existing `tenant` tag on `issuance.duration`/`issuance.requests` — additive, scoped to these two methods only.
  - **Out of scope (see `spec-deltas.md` D-6)**: `issueCredentialWithoutAuthorization` (bootstrap/LEAR pre-registration path) is not touched — it still emits no delivery trace at all. Left as an open, explicit gap pending a PM/Architect decision, not silently forgotten.
  - **EC-04 (idempotency)** required no new production code or test: `IdempotencyFilter` short-circuits a cache-hit entirely above the controller/workflow, so `auditDelivery` structurally cannot be invoked twice for the same idempotency key — already demonstrated by the pre-existing `IdempotencyFilterTest.replayWithSameKey_returnsCachedBody_andInvokesChainOnce`.
  
 - Tests: `DeliveryTraceTest`, `RecipientPseudonymizerTest`, `AuditServiceImplTest` (new files), plus `IssuanceWorkflowImplTest` (tenant fail-closed, hybrid partial-failure severity, wallet-only trace, audit-channel-failure resilience) and `IssuanceMetricsTest` (`tenant.id` tag) extended.

### Added - 2026-08-03
- Chance issuance metrics by logs

### Fixed - 2026-07-30

- **EUD-71 — Select form and issue credential (conformance reinforcement)**: the issuance flow (`IssuanceWorkflowImpl`) already satisfied AC-03/AC-04 on the backend side; this Story adds 2 conformance tests to `IssuanceWorkflowImplTest` (persistence of `credential_format` on direct `dc+sd-jwt` issuance, persistence of the catalog's `credential_configuration_id` as `credentialType` on OID4VCI issuance) to close the documented coverage gap. No production code change — this Story consumes EUD-72's catalog and requires no new endpoints.
- **Documented tech debt (non-blocking)**: the `IssuanceController_IT` integration test (`WebTestClient` + Testcontainers) planned in `tasks.md` is postponed. Investigation found no Testcontainers integration test anywhere in the repository, nor the base package/class the enriched documentation assumed as a starting point; building it is a new infrastructure effort, not an L-sized task. The HTTP contract (incl. 400/401) is already covered by `IssuanceControllerTest` (mocks); ES-02 (403 via real PDP) remains a known integration-coverage gap, with no automated test yet.

### Added

- **Business event log for issued credentials**: new `CredentialIssuedLogger` (domain port `shared/domain/service` + `CredentialIssuedLoggerImpl` in `shared/infrastructure/service`, following the same interface/impl split as `AuditService`) logs one line per credential issuance outcome — `event=business.credential.issued tenant=<tenant> configurationId=<id> outcome=ok|error` (`errorType=<SimpleName>` added on failure). Tenant is resolved from MDC (`tenantDomain`, bridged from the Reactor context by `MdcContextConfig`), with `unknown` as fallback for tenant/configurationId, matching the previous counter's semantics.
  - Logged at the two places a credential is actually signed and handed to the holder: `Oid4VciCredentialWorkflowImpl.createCredentialResponse` (OID4VCI `/credential`, where the wallet collects the credential) and the direct-delivery leg of `IssuanceWorkflowImpl.executeIssuanceForModes` (the signed credential returned synchronously in the API response). A credential offer dispatched by email/UI does **not** log — no credential exists yet at that point.
  - **Replaces** the previous Micrometer counter `business.credential.issued` in `IssuanceMetrics` (tags `tenant`/`configuration_id`/`outcome`), removed along with its defensive `try/catch` + one-shot failure-log guard — a plain `log.info`/`log.warn` call cannot throw the way `MeterRegistry.register` could on a meter-type collision. `issuance.requests`, `issuance.duration`, `oid4vci.token.requests` and `idempotency.cache.hits` are unaffected.
  - Tests: `CredentialIssuedLoggerImplTest` (new, Logback `ListAppender`: event/tenant/outcome/errorType content, `unknown` fallbacks), `Oid4VciCredentialWorkflowImplTest` and `IssuanceWorkflowImplTest` (`verify()` on the mocked `CredentialIssuedLogger` instead of counter assertions).

- **EUD-72 (US-02) — Tenant credential catalog admin API**: a tenant administrator can now read and replace the set of credential types enabled for their own tenant, without a redeploy or a manual DB change.
  - `CredentialCatalogController`: new `GET`/`PUT /admin/v1/credential-catalog`. The tenant is always taken from the reactive context (`TenantDomainWebFilter`), never from the request body. `GET` requires `isTenantAdmin()` only — a SysAdmin operating from the platform tenant keeps its cross-tenant read-only view; `PUT` additionally requires `canWrite()`, so that same read-only SysAdmin gets `403`.
  - `TenantCredentialProfileService.getCatalog()`: returns the **full global registry**, each entry flagged `enabled` for the current tenant (`CredentialCatalogEntryDto`: `credentialConfigurationId`, `displayName`, `enabled`), sorted by display name. `displayName` falls back to the configuration id when the profile has no `credentialMetadata.display[0].name` (no i18n yet).
  - `TenantCredentialProfileService.updateCatalog(Set<String>)`: full replace of the tenant's enabled ids. Validates `enabledConfigurationIds ⊆ CredentialProfileRegistry` **before** touching the DB (unknown id ⇒ error, zero writes), then performs an atomic `deleteAll + insert`, and invalidates the tenant's Caffeine entry only after a successful commit. `PUT` with an empty set is rejected upfront by bean validation (`@NotEmpty` on `UpdateCredentialCatalogRequest`); the empty set stays reachable on the service as the reset primitive.
  - `R2dbcTransactionConfiguration`: first reactive transaction wiring in the Issuer (`R2dbcTransactionManager` + programmatic `TransactionalOperator`; `@EnableTransactionManagement` intentionally omitted since no declarative `@Transactional` is used). Needed so a failure mid-replace rolls back instead of leaving the tenant with zero rows. The transactional connection is borrowed once via `ConnectionFactory.create()`, which is where `TenantAwareConnectionFactoryDecorator` sets the per-tenant `search_path`, so every statement of the transaction runs against the right schema.
  - `SharedExceptionHandler` / `GlobalErrorTypes`: new RFC-7807 mappings — `UnknownCredentialConfigurationException` → 400 `unknown_credential_configuration`, `CredentialCatalogNotConfiguredException` → 404 `credential_catalog_not_configured`.
  - `SecurityConfig`: `CREDENTIAL_CATALOG_PATH` registered in both `customAuthenticationWebFilter`'s matcher and `unifiedFilterChain`'s security matcher (authenticated, not public), same as EUD-169's delivery-config path.
  - Migration `V9__Add_updated_at_to_tenant_credential_profile.sql`: adds `updated_at TIMESTAMPTZ`, backfills existing rows from `created_at`, then sets `DEFAULT now()` + `NOT NULL`. `TenantCredentialProfile` gained the matching `updatedAt` component; the application stamps both timestamps on each `updateCatalog` write.
  - Tests: `TenantCredentialProfileServiceImplTest` (catalog projection, display-name fallback, unknown-id rejection with no write, cache invalidation only after commit, missing-tenant rejection), `CredentialCatalogControllerTest` (authz matrix for GET/PUT, `@NotEmpty` rejection, error mappings), `CredentialCatalogTransactionalIT` (Testcontainers: committed write readable back from the tenant schema, isolation between tenants, idempotent re-apply of the same set, rollback to the previous state on a mid-replace failure), `CredentialIssuerMetadataServiceImplTest` (updated for the new empty-catalog semantics), `ArchUnitTest` (allow-listed `R2dbcTransactionConfiguration`, whose beans are consumed by injection only).

### Changed

- **BREAKING (operational) — an unconfigured tenant catalog now means "nothing enabled", not "everything enabled"**: the `tenant_credential_profile` table used to be interpreted as an optional filter, so a tenant with zero rows was implicitly allowed to issue every credential type in the global registry. That backward-compatibility fallback is gone; the catalog must now be configured explicitly.
  - `TenantCredentialProfileServiceImpl`: `getAvailableProfiles()` returns an empty map and `isProfileAllowed(...)` returns `false` when the tenant has no enabled id (previously: all profiles / always `true`).
  - `RequireCredentialProfileAllowedForTenantRule` (PDP): an unconfigured tenant no longer passes the rule for any credential type — issuance is denied instead of silently allowed.
  - `CredentialIssuerMetadataServiceImpl`: `/.well-known/openid-credential-issuer` advertises an empty `credential_configurations_supported` for an unconfigured tenant instead of the full global set, so wallets no longer see types the tenant was never meant to issue.
  - `GET /admin/v1/credential-catalog` answers **404 `credential_catalog_not_configured`** when no entry is enabled — covering both a never-configured tenant and one whose stored ids are all unknown to the registry.
  - **Deployment note:** every existing tenant must have its rows seeded in `tenant_credential_profile` (done in `eudistack-platform-dev`, alongside the other tenant seeds) before this version is rolled out; otherwise that tenant stops issuing and advertises no credential configurations. The change is fail-closed by design — the previous behaviour let a misconfigured tenant issue the entire catalog.
  - Cache note: enabled ids are cached per JVM (Caffeine, 5 min TTL) and `updateCatalog` invalidates only the local entry, so on a multi-replica deployment other replicas converge within the TTL.

## [3.6.26] - 2026-07-29

### Added

- **EUD-168 — Direct delivery is decided by the schema, not by tenant configuration (FR-06, FR-02)**: this **replaces the previous EUD-168 entry**, which described the opposite capability — enabling direct delivery for any holder-bound type by supplying a `holder_key`. That rule is withdrawn.
  - **`proof_types_supported` is the single signal of holder binding** (ADR-110). Present ⇒ bound, the Credential Endpoint demands a key proof, and direct delivery is impossible — direct has no wallet and therefore no proof-of-possession. Absent ⇒ unbound and eligible for direct. `cryptographic_binding_methods_supported` (which describes how key material is represented, not whether it is required) and the proprietary `cnf_required` no longer decide anything. The Credential Endpoint now reads the same field as the issuance path, so the two cannot drift apart.
  - **`SchemaDeliveryCeiling` is a ceiling, not a default**: eligibility resolves as `tenant configuration ∩ schema ceiling`. A stored configuration that predates this rule and still lists `direct` for a bound type is intersected away rather than honoured, at issuance time and on the delivery-config write path alike. `GET /api/v1/backoffice/delivery-config/{id}` now returns `schema_eligible_modes` so a TenantAdmin sees why a mode is unavailable instead of discovering it through a rejected write.
  - **Profile invariants are checked at startup, not at first issuance**: `CredentialProfileBindingInvariant` fails the boot naming the `credential_configuration_id` and the offending field. Absence must be declared by removing a key, never by emptying it.
  - **Profiles migrated**: `gx.labelcredential.w3c.2`, `learcredential.machine.sd.1` and `learcredential.machine.w3c.3` drop both OID4VCI binding fields and become eligible for direct delivery. They also stop requiring a key proof in the wallet flow, so the label credential becomes a bearer attestation end-to-end — a product decision per type, not a technical adjustment.
  - **Scoped, temporary exception (AD-8)**: the two `learcredential.machine.*` types keep `cnf_required: true` and build their `cnf` from the `holder_key` in the issuance request, for **every** delivery mode rather than the direct one alone — with `proof_types_supported` gone, no key proof reaches the wallet flow either. `HolderKey` and the `holder_key` request field therefore survive, scoped to a closed list of two configuration ids instead of being a general capability. The key is mandatory for those types: a missing one is a rejected request, never an issuance that silently drops the `cnf`.
  - **The exempted `cnf` travels on the `issuance` row** (`holder_cnf`, `V12`): the wallet delivery modes sign in a *later* request than the one carrying the `holder_key` — the OID4VCI Credential Endpoint, where an exempted type receives no key proof either — so the key has to outlive the issuance request. Reading `bindingInfo.cnf()` alone there made `email`/`ui` delivery of `learcredential.machine.*` fail at signing with `Missing cnf (expected kid/jwk/x5c)` while the direct mode worked; the Credential Endpoint now falls back to the persisted value, with the key proof still winning whenever one arrives (cryptographic evidence before issuer assertion). Nullable column, populated only for the exempted types, holding public key material only.
  - **Known limitation**: that `holder_key` arrives with no proof of possession, so the resulting `cnf` is an issuer assertion rather than cryptographic evidence. It degrades nothing today — the Verifier's `client_credentials` flow already skips that binding check — but reactivating that check is a prerequisite for the claim to mean anything.

## [3.6.25] - 2026-07-28

### Added

- **EUD-169 — Configure eligible delivery modes per tenant/credential type (FR-09, FR-02)**
  - `TenantDeliveryConfigService` / `TenantDeliveryConfigServiceImpl`: tenant admins can now persist which delivery modes (`direct`, `email`, `ui`) are eligible for a given `credential_configuration_id`, stored under the `tenant_config` key `issuer.delivery.modes.<credential_configuration_id>` — the same key EUD-167's issuance-time eligibility check reads, so admin changes take effect without a redeploy. No new DDL.
  - `DeliveryEligibilityResolver`: resolves the effective eligible set for the `GET` admin endpoint as the tenant's configured modes, or a `cnfRequired()`-aware default (`email,ui` vs `direct,email,ui`) when no explicit configuration exists — kept consistent with the default EUD-167 applies at issuance time.
  - `DeliveryMode.toCanonicalCsv(Set<DeliveryMode>)`: canonical, deduplicated, alphabetically-sorted CSV serialization; round-trips with the existing `DeliveryMode.parse(String)`.
  - `DeliveryConfigController`: new `GET`/`PUT /api/v1/backoffice/delivery-config/{credentialConfigurationId}` endpoints for a TenantAdmin to view and set the eligible modes for a credential type in their own tenant — `403` for non-admin callers, `404` for an unknown or tenant-disabled `credential_configuration_id`, `400` for an empty or unrecognized mode set.
  - `SharedExceptionHandler` / `GlobalErrorTypes`: new RFC-7807 mappings — `InvalidDeliveryConfigException` → 400 `invalid_delivery_config`, `DeliveryConfigProfileNotFoundException` → 404 `delivery_config_profile_not_found`.
  - `SecurityConfig`: registered the new backoffice path in both `customAuthenticationWebFilter`'s matcher and `unifiedFilterChain`'s security matcher (authenticated, not public) — required for the endpoint to receive CORS/security headers and go through the standard auth filter.
  - Integration with EUD-167's `IssuanceWorkflowImpl#resolveAndValidateDeliveryModes`: the `cnfRequired` exclusion of `direct` is now a hard rule enforced even when a tenant admin has explicitly configured `direct` for such a credential type — an explicit override cannot bypass the cryptographic-binding requirement.
  - Tests: `DeliveryModeTest` (canonical CSV, `isDirect`, parse edge cases — merged with EUD-167's coverage), `TenantDeliveryConfigServiceImplTest` (upsert, replace-not-merge, tenant key isolation, ES-01/ES-06), `DeliveryEligibilityResolverTest` (AC-02/03/05, EC-04, fail-closed), `DeliveryConfigControllerTest` (authz guards, ES-01..04), `IssuanceWorkflowImplTest` (regression test for the explicit-override hard rule), `SharedExceptionHandlerTest` (new error mappings).
  - Token tag in metrics.

## [3.6.24] - 2026-07-23

### Added (23-07-2026)

- **Direct & hybrid credential delivery (EUD-167)**: form-based issuance can now return the signed credential synchronously in the `POST /api/v1/issuances` response, with no wallet involved. The request declares one or more `delivery` modes (`direct`, `email`, `ui`); **hybrid** is the presence of ≥2 modes (e.g. `direct,email`), delivering the credential directly **and** dispatching the wallet offer in a single operation. The response carries an explicit per-mode `delivery_results` array (`{mode, status, error?}` with `delivered`/`dispatched`/`failed`), added additively to `IssuanceResponse` so existing clients are unaffected. The hybrid wallet path is isolated with `.timeout(issuance.hybrid-wallet-timeout-seconds, default 30s).onErrorResume(...)`, so a wallet failure or timeout reports `wallet=failed` without invalidating the already-delivered direct credential (0 inconsistent issuances); the direct path stays fail-closed on signing/persistence errors. Delivery-mode eligibility is validated **before** signing/dispatching/persisting via a per-tenant key `issuer.delivery.modes.{credentialConfigurationId}` (read from `TenantConfigService`, safe default derived from `cnfRequired()`): an unknown/blank mode returns `400 invalid_request` (`InvalidDeliveryModeException`) and a non-eligible mode returns `409 delivery_mode_not_eligible` (`DeliveryModeNotEligibleException`). Directly delivered credentials are persisted with their revocation status pointer (revocable without re-issuance). `IdempotencyFilter` now caches and replays the full response body (not just status + `Location`), so a retry with the same `X-Idempotency-Key` returns the identical result without a duplicate issuance. Issuance audit events (`credential.issued` / `credential.issue.failed`) now record delivery mode, per-mode outcome and tenant, without the recipient's e-mail. Wallet-only issuance returns `202` with the `delivery_results` body instead of an empty response.

## [3.6.23] - 2026-07-22

### Added

- **API Client — M2M authentication gate for unattended issuance intake (EUD-75 / US-02)**:
  - External systems can now authenticate as a registered API client via `POST /oauth/token` with `grant_type=client_credentials`, receiving a short-lived (≤ 5 min) JWT with `caller_type=M2M` and `can_trigger_issuance` claims.
  - New `api_client` table (schema-per-tenant, `V8__Add_api_client_table.sql`) with `authorization_status` (`ACTIVE`/`REVOKED`/`SUSPENDED`) and BCrypt-hashed secrets.
  - `IntakeCallerAuthorizationFilter` gates `/api/v1/intake` (endpoint itself lands with EUD-74): `403` if the token isn't `M2M` or lacks `can_trigger_issuance`, `401` if unauthenticated/expired/unknown-issuer — fail-closed on repository failure.
  - Uniform `invalid_client` response for a non-existent `client_id` vs. an incorrect secret, to prevent client enumeration.
  - Every gate decision (admitted or rejected) is audited with tenant, caller identity, result and cause — never the secret or full token.

## [3.6.22] - 2026-07-22

### Added

- **EUD-98 — Know the result of the revocation and leave a trace of the reason**
  - `RevokeCredentialRequest`: added optional/nullable `reason` field (backward-compatible) so the operator's revocation reason can be traced (AC-07, EC-01).
  - `RevocationAuditDetails`: new value object building the audit details map per conv-quality-security-gates §10.2, with PII redaction by design (never accepts `Issuance`, only primitives) and reason sanitization (truncated to 280 chars, `"not-provided"` marker when absent/blank) (AC-04, AC-07, EC-01, ES-01).
  - `AuditService` / `AuditServiceImpl`: new `auditAttempted` method, reusing the existing `AUDIT` logger + MDC pattern — no new event bus (AC-03).
  - `RevocationWorkflow`: resolves the operator identity via `ReactiveSecurityContextHolder` (fallback `"unknown"` + `WARN` log when not resolvable, EC-02); emits `credential.revoke.attempted` right after loading the issuance (or before the 404 on a missing one); enriches `credential.revoked` (success) with the resolved operator, the credential's organization/tenant and the sanitized reason, replacing the previous `userId=null` minimal audit; emits `credential.revoke.failed` on any denial or execution error, with a categorized `error.type` (`invalid_status`, `unauthorized_role`, `tenant_mismatch`, `issuance_not_found`) and no stacktrace/PII, without altering the HTTP error mapping owned by EUD-97 (R-2); both audit emissions are wrapped in try/catch so a logging failure never reverts or fails an already-consumed revocation (ES-04).
  
 - Tests: new `RevocationAuditDetailsTest`; extended `RevocationWorkflowTest` with audit content, attempted→success/failed ordering, unknown-actor fallback, categorized failure and ES-04 assertions (AC-01, AC-02, AC-03, AC-07, EC-02, ES-04).

### Added

- **Per-tenant email language**: transactional emails are now localized per tenant instead of using a single global value. A new `issuer.default_lang` key in `tenant_config` (supported: `en`, `es`) drives the locale for every email — subject and template rendering. When the key is absent, blank, or unsupported for a tenant, it falls back to the global `APP_DEFAULT_LANG` (default `en`), so existing tenants are unaffected. `EmailServiceImpl` resolves the language reactively (alongside `issuer.mail_from`) while inside the tenant-scoped Reactor context, and threads the resolved locale into the Thymeleaf `Context` and into the new `TranslationService.translateWithLocale(...)` / `getLocaleOrDefault(...)` methods. Flyway migration `V7__Seed_default_lang.sql` seeds a placeholder `issuer.default_lang = 'en'` per tenant; real per-tenant values are set in the sibling `eudistack-platform-dev` repo (`postgres/seed-tenants[.stg].sql`).
  - Note: the locale-aware API is named `translateWithLocale(code, locale, args)` (not a `translate` overload) on purpose — an overload with a `String locale` before `Object... args` is ambiguous with `translate(code, args)` under Java varargs resolution and would silently capture a string message argument as the locale.

## [3.6.21] - 2026-07-16

### Added

- **EUD-97 — Protect revocation against non-revocable states and out-of-scope credentials**
  - `SharedExceptionHandler`: `UnauthorizedRoleException` now maps to **403 Forbidden** (was 401) — an authenticated operator denied by scope/capability is a permissions issue, not an authentication failure (AC-03, AC-05).
  - `SharedExceptionHandler`: new handler for `InvalidCredentialStatusTransitionException` → **409 Conflict** with a readable detail, instead of falling through to the catch-all 500 (AC-06, ES-03).
  - `GlobalErrorTypes`: added `INVALID_CREDENTIAL_STATUS_TRANSITION` error code.
  - `RevocationWorkflow`: revoking a non-existent `issuanceId` now returns **404 Not Found** (`IssuanceNotFoundException`) instead of silently completing (ES-02).
  - `RevokeCredentialRequest` / `BitstringStatusListController`: `issuanceId` is now validated as non-blank (`@NotBlank` + `@Valid`), returning **400 Bad Request** for empty/missing values (ES-01).
  - Tests: `RequireValidStatusRuleTest` (parametrized over all non-VALID statuses), `BitstringStatusListControllerRevokeIT` (first Testcontainers-based integration test in this repo — covers AC-01..AC-06, EC-01, EC-03, ES-01, ES-02 end-to-end against a real Postgres and the real security filter chain).

### Tests (25-06-2026)

- **Archive terminated procedures**: Added unit tests for `CredentialStatusEnum` covering ARCHIVED→ARCHIVED rejection, WITHDRAWN/REVOKED/EXPIRED→ARCHIVED allowed transitions, and ARCHIVED having no outgoing transitions (EC-02, ES-01).

## [3.6.20] - 2026-06-19

### Changed

- **OID4VCI — Credential Issuer Metadata**: Added `deferred_credential_endpoint` field to the `/.well-known/openid-credential-issuer` response. The endpoint URL is derived from the public issuer base URL at runtime, consistent with the other OID4VCI endpoint fields.
- **CredentialOfferWorkflow**: Added structured log lines in `CredentialOfferWorkflowImpl.findCredentialOfferById` to trace TX code notification dispatch — `INFO` when a TX code is present and the notification email is sent, `DEBUG` when no TX code is found and the email step is skipped.

### Added

- Observability configuration

### Fixed

- **OID4VCI — nonce consumed before signature validation**: `ProofValidationServiceImpl.verifyProof()` deleted the nonce from the cache before verifying the JWT signature. A 502 mid-flight caused the nonce to be lost; any subsequent retry propagated as `ProofValidationException("Error during JWT validation")` (generic catch) instead of surfacing the root cause. Refactored into a two-step flow: `checkNonce()` verifies the nonce exists but does NOT delete it; deletion only happens after `validateSignatureAccordingToHeader()` succeeds. Tests updated to assert the nonce is not consumed on signature failure.
- **OID4VCI — `CacheStore.get()` emits error on cache miss**: `CacheStore.get()` returned `Mono.error(NoSuchElementException)` when the key was absent. Callers using `.switchIfEmpty()` never saw the empty signal — `switchIfEmpty` only fires on `Mono.empty()`, not on `Mono.error()` — so a cache miss bypassed the intended error mapping and propagated as an uncaught exception. Fixed to return `Mono.empty()` on miss. All callers that previously relied on `onErrorMap(NoSuchElementException.class, ...)` migrated to `switchIfEmpty(Mono.error(...))` (`AuthorizationServiceImpl`, `TokenServiceImpl` — 5 sites).

### Fixed (23-06-2026)

- **OID4VCI — Wallet deep-link in activation email**: the wallet base URL embedded in the credential-offer email (`{wallet}/protocol/callback?credential_offer_uri=...`) is now resolved per the topology the request arrived through, via the new `UrlResolver.publicWalletBaseUrl()`, instead of the static `issuer.wallet_url` tenant-config value. Previously a tenant accessed through a non-canonical custom domain received an email pointing at whatever single URL was stored in `tenant_config`, mismatching the domain the user actually used. Resolution is keyed on the **request host** (not the `X-Tenant` header, which carries the same tenant id for every domain a tenant is reached through and therefore cannot tell canonical from custom): if the host matches a custom-domains registry entry's `issuer` host, the entry's `wallet` URL is returned (non-canonical, separate wallet host); otherwise it falls back to `requestOrigin + /wallet` (canonical, path-based — issuer and wallet share the origin). Same registry-backed mechanism as `expectedVerifierBaseUrls`. `TenantCustomDomainsLoader` exposes a new host→wallet index (`findWalletUrlByIssuerHost`). `publicWalletBaseUrl` is threaded through `IssuanceController` / `BootstrapController` / `CredentialOfferRefreshController` → `IssuanceWorkflow` / `CredentialOfferRefreshWorkflow` → `CredentialOfferService.createAndDeliverCredentialOffer`. The `issuer.wallet_url` tenant-config lookup is no longer used for the deep link.

### Fixed (19-06-2026)

- **PBAC — Legacy credential resolution**: `PolicyContextFactory.resolveProfile` now falls back to `CredentialProfileRegistry.getByCredentialType(...)` when no profile matches by `credential_configuration_id`. Real DOME legacy credentials carry the bare semantic type in `type[]` (e.g. `LEARCredentialEmployee`) instead of the versioned config-id, so policy evaluation previously rejected them with `InvalidCredentialFormatException: No profile found for credential type`. Required for the dual-format read flow during the DOME sunset window.
- **Tenant search path**: `TenantAwareConnectionFactoryDecorator` now wraps the resolved schema name in double quotes when issuing `SET search_path`, preventing case-sensitivity mismatches and identifier-syntax failures for tenants whose schema requires explicit quoting.

### Changed (19-06-2026)

- **Credential profile loading**: `CredentialProfileRegistry` now recursively scans `${credential.profiles.path}/**/*.json` (previously only the top-level directory) so DOME legacy profiles dropped under `legacy/` subfolders are picked up automatically. Sample profiles matching `*.sample*.json` are skipped to avoid polluting the registry with fixture data.
- Accept multiple verifier URLs to validate `iss` in the access token.

### Fixed (18-06-2026)
- **OID4VCI — Credential Offer URL**: `UrlResolverImpl.publicIssuerBaseUrl()` now derives the public URL from `issuerContextPath` (`spring.webflux.base-path`) instead of the `X-Tenant` header. CloudFront injects `X-Tenant` on all ALB-bound requests, including canonical deployments (e.g. `sandbox.stg.eudistack.net/issuer`), so the previous check incorrectly stripped the `/issuer` prefix, generating a credential offer URI that CloudFront routed to S3 instead of the ALB → 403. Non-canonical deployments (custom domain, empty base-path) are unaffected.
- **OID4VCI — Verifier URL resolution**: `UrlResolverImpl.expectedVerifierBaseUrl()` now uses `TenantCustomDomainsLoader.findVerifierUrl()` (new `Optional`-returning method) when `X-Tenant` is present. If the loader has an entry for the tenant (non-canonical deployment), the configured verifier URL is returned; otherwise it falls back to `origin + verifierContextPath`. This avoids incorrectly deriving the verifier URL from the issuer origin on custom-domain deployments (e.g. `issuer.dome-marketplace-lcl.org/verifier` instead of the actual verifier domain).

### Changed (17-06-2026)
- Added custom domains registry to allow Issuer and Verifier URL for non-canonical deployments.
- **CORS**: Added CORS configuration to `bootstrapFilterChain` and registered `/w3c/**` and `/token/**` paths in `CorsConfig` to cover status list endpoints accessible by external wallets.

### Changed (15-06-2026)
- Removed duplicated `sub` JWT claim from W3C credentials, relying on `credentialSubject.id` as the subject identifier.
- **Tenant Resolution**: `TenantDomainWebFilter` now gives precedence to the `X-Tenant` header over the request host subdomain. If the header is absent, the tenant is resolved from the first host segment, using the effective forwarded host when `forward-headers-strategy: framework` is enabled. Environment suffixes such as `-stg`, `-dev` and `-pre` are stripped before the tenant registry lookup.
- Improved GDPR compliance by reducing PII logging.
- Upgraded `org.bouncycastle:bcprov-jdk18on` from `1.80` to `1.84` to address security advisories.
- Added Netty version override to `4.1.132.Final` to remediate CVE-2026-33870 affecting `netty-codec-http`.

### Fixed
- **Mail — kpmg template**: Remove unused `<style>` block with `@media` queries and `display: none` from `credential-offer-email-v2.html`. The CSS classes defined were never applied to any element (dead code), but the `display: none !important` rule was triggering corporate email filters (Exchange/Outlook) causing silent delivery failure. Fix has no visual impact. Also replace hardcoded event-specific header text (`Spring Meeting 2026` / `Encuentro de Primavera 2026`) with the generic `email.credential-offer.header` value.

### Added
- **Vintegris** Allow Vintegris signature

## [3.6.19] - 2026-06-09

### Fixed

- **OID4VCI — Holder Binding**: `cnf.jwk` and `credentialSubject.mandate.mandatee.id` now reference the same P-256 key pair. Previously `buildFromJwk()` assigned a random UUID as `subjectId`, so `mandatee.id` was pre-set to an arbitrary `did:key` from the portal form while `cnf.jwk` held the actual wallet key. Fixed by deriving `did:key` from the proof JWK (compressed EC point + P-256 multicodec varint `[0x80, 0x24]` + base58btc) and injecting it into `mandatee.id` at signing time. Affects all LEARCredentials with `mandate.mandatee` structure (`jwt_vc_json` and `dc+sd-jwt`) in both browser mode (Wallet PWA) and server mode (EBW).

## [3.6.18] - 2026-06-08

### Fixed
- **PBAC — Revocation**: `PolicyContext.hasPowerWithDomain` now uses case-insensitive domain comparison (`equalsIgnoreCase`) to match the behaviour of `PolicyContextFactory.resolveTenantAdmin`. A user with `Onboarding/Execute/domain=DOME` (uppercase in JWT) was rejected when the request `X-Tenant-Id` header arrived as `dome` (lowercase), causing an erroneous 401 on credential revocation despite holding the correct power.

## [3.6.17] - 2026-06-08

### Fixed
- **Mail**: Improve fallback alt text for blocked QR images

## [3.6.16] - 2026-05-28

### Fixed
- **Signature**: Validate key status for enabled and valid states

## [3.6.15] - 2026-05-26

### Fixed
- **Mail**: Fix default mail address

## [3.6.14] - 2026-05-22

### Fixed
- **Label Credential**: Fixed `subject` field showing empty in the credential procedure list — now correctly extracts the identifier from the end of the credential subject ID.

## [3.6.13] - 2026-05-21

### Changed

- **BBDD**: restore flyway migration for V1 and modify tenant_signing_config to V5

## [3.6.12] - 2026-05-19

### Changed

- **Signature**: add multiversion and multiprovider signature support

## [3.6.11] - 2026-05-19

### Fixed
- **Auth Endpoint:** Exposed `tenantType` in the `/api/v1/me` response payload by retrieving it from the tenant configuration service.

## [3.6.10] - 2026-05-18
### Added

- Centralized regex-based masking to prevent leakage of PII and secrets in logs.
- Direct delivery issuance: the credential is signed and returned immediately at issuance time.

### Changed

- The `delivery` parameter in the issuance request is expected to be a comma-separated string, e.g. `"email,direct"`.

### Fixed

- The `proof` parameter is no longer required by default; it is required only when cryptographic binding is requested.
- When mapping W3C credentials, `credentialSubject.id` is no longer overwritten if already present.
- UI QR credential offer now returns HTTPS wallet URL instead of openid-credential-offer://

## [3.6.9] - 2026-05-15

### Fixed
- Allow tenant admins to delegate onboarding when issuing credentials on behalf of a tenant in multi-organization setups.
- Fix organization ID extraction from the token when validating LEAR credential power delegation.

## [Unreleased]

### Added
- **CredentialProfile**: add `summary_claims`.

## [3.6.8] - 2026-05-13

### Added

- **Credential offer email**: Added knowledge base link to the credential offer email to help users access support resources.

## [3.6.7] - 2026-05-05

### Changed

- **Credential offer email v2**: Simplified steps assuming Wallet is already installed — removed download steps, replaced with open Wallet → scan QR with Wallet scanner → confirm. Removed "Open in Wallet" button section.
- **i18n**: Updated `step1-v2`, `step2-v2`, `step3-v2` keys and added `*-detail-v2` variants in `messages.properties` and `messages_es.properties`. Removed `step4-v2` and `wallet-hint-v2`.

## [3.6.6] - 2026-04-30

### Changed

- **Credential offer email v2**: Updated template.

## [3.6.5] - 2026-04-29

### Fixed

- Credential mandatorPath validation - Fixed organization path validation

## [3.6.4] - 2026-04-28

### Added

- **Credential offer email v2**: implemented tenant-specific email template rendering for the KPMG tenant.

## [3.6.3] - 2026-04-28

### Fixed

- **Credential offer double-send** — `GET /credential-offer/refresh/{token}` eliminado. El refresco de la oferta pasa ahora a una página Angular en el MFE (`credential-offer/refresh/:token`), evitando que los escáneres de email (ATP Safe Links) activen el reenvío al seguir el enlace automáticamente. El backend expone únicamente `POST /credential-offer/refresh/{token}` (JSON, sin Thymeleaf), con CORS habilitado para las llamadas cross-origin del MFE.
- **`buildRefreshUrl`** — la URL de refresco incluida en el email apunta ahora a `issuer.frontend_url` (MFE) en lugar de a la URL pública del backend.
- Eliminadas las plantillas Thymeleaf `credential-offer-refresh-*.html`, sustituidas por la página Angular.

## [3.6.2] - 2026-04-27

### Changed
- Refactored `CredentialOfferServiceImpl` and `EmailServiceImpl` to eliminate redundant URI building logic, centralizing wallet-specific URL formatting in the email adapter.

### Fixed
- Resolved `SyntaxError: Unexpected token '<'` in wallet frontedn. The `credential_offer_uri` now correctly points to the raw metadata JSON endpoint instead of the nested wallet UI URL.
- Improved email QR code compatibility. The QR code now uses an HTTPS deep link, allowing users to scan it directly with native mobile cameras instead of requiring the specific wallet app camera.

## [3.6.1] - 2026-04-27

### Changed

- Changed emails templates colours to match the new EUDIStack palette.
- **Refactor:** Migrated manual string manipulation in `buildWalletDeepLink` to a more robust approach using `UriComponentsBuilder`.

### Fixed
- Resolved `SyntaxError: Unexpected token '<'` in wallet frontedn. The `credential_offer_uri` now correctly points to the raw metadata JSON endpoint instead of the nested wallet UI URL.

## [3.6.0] - 2026-04-24

### Changed (EUDI-017 — URL resolution refactor)

Single source of truth for public and internal URLs. The 3.4.6..3.5.3
chain of patches (ISSUER_BASE_URL_CONTEXT_KEY → ServerWebExchange context
attribute → fields on DualTokenAuthentication) is collapsed into a clean
port + explicit-parameter design. Controllers resolve the public issuer
base URL from the live `ServerWebExchange` via `UrlResolver` and pass it
as an explicit parameter down the workflow / service chain. No domain
code reads URLs from config or from the Reactor context any more.

- **Added `UrlResolver` port** (`shared/domain/spi`) + implementation. Exposes:
  `publicIssuerBaseUrl(exchange)`, `publicOrigin(exchange)`,
  `expectedVerifierBaseUrl(exchange)`, `internalIssuerBaseUrl()`,
  `internalVerifierBaseUrl()`, `rewriteToInternalVerifier(publicUrl)`. The
  rewrite method preserves the URL path so that a verifier `jwks_uri` with
  the `/verifier` base-path is swapped to the intra-VPC origin without
  duplicating the prefix (regression covered by dedicated test).
- **Auth hot path** (`CustomAuthenticationManager`,
  `DualTokenAuthentication`, `DualTokenServerAuthenticationConverter`,
  `SecurityConfig`, `VerifierService(Impl)`): the converter captures the
  live `ServerWebExchange` into the auth token, the manager consumes it
  and asks `UrlResolver` for the expected `iss` values, doing exact-match
  against issuer and verifier URLs. No APP_URL / APP_VERIFIER_URL fallback.
  `VerifierService.verifyTokenSkippingIssuerCheck` removed — callers now
  pre-match iss unconditionally; the service validates signature + expiry only.
  `VerifierServiceImpl` composes the well-known URL with
  `UriComponentsBuilder` (path segments, never string concatenation), so
  the internal base-path is preserved even when endpoints start with a `/`.
- **Domain services** (`TokenService`, `AuthorizationServerMetadataService`,
  `AuthorizationService`, `CredentialOfferService`,
  `CredentialIssuerMetadataService`, `StatusListProvider`), **workflows**
  (`IssuanceWorkflow`, `Oid4VciCredentialWorkflow`, `HandleNotificationWorkflow`,
  `CredentialOfferRefreshWorkflow`, `Get{AuthorizationServer,CredentialIssuer}MetadataWorkflow`,
  `RevocationWorkflow`, `StatusListWorkflow`) and **controllers**
  (`Par`, `Token`, `Authorize`, `Credential`, `Notification`,
  `AuthorizationServerMetadata`, `CredentialIssuerMetadata`,
  `CredentialOfferRefresh`, `Issuance`, `Bootstrap`,
  `BitstringStatusList`): every method that needed the issuer base URL now
  receives it explicitly as `publicIssuerBaseUrl`; controllers inject
  `UrlResolver` and resolve from the exchange. ~30 files touched.

### Removed

- `AppConfig.getIssuerBackendUrl`, `getVerifierUrl`,
  `isIssuerBackendIssuer`, `isVerifierIssuer`, `baseOriginMatches`,
  `stripFirstLabel` — `iss` validation is exact-match now, via `UrlResolver`.
- `IssuerProperties.getIssuerBackendUrl`, `getVerifierUrl`,
  `isIssuerBackendIssuer`, `isVerifierIssuer`. The port only exposes
  internal URLs and non-URL settings.
- `AppProperties.url`, `verifierUrl` + `app.url` / `app.verifier-url` in
  `application.yml`. Public URLs are derived at runtime; no static config.
- `IssuerBaseUrlWebFilter` + `Constants.ISSUER_BASE_URL_CONTEXT_KEY` —
  the Reactor-context approach was never reliable under Spring Security
  (superseded in 3.5.1). Everything flows through `UrlResolver` now.
- `DualTokenAuthentication.requestBaseUrl` /
  `expectedVerifierBaseUrl` (replaced by a single `ServerWebExchange`
  field), `DualTokenServerAuthenticationConverter` constructor arg
  (`configuredContextPath`), `SecurityConfig` constructor arg,
  `VerifierService.verifyTokenSkippingIssuerCheck`,
  `CredentialIssuerMetadataServiceImpl.fallbackUrl`.

### Migration note

- Remove `APP_URL` and `APP_VERIFIER_URL` from every deployment (docker-
  compose, STG/PRO IaC, local dev). The issuer no longer reads them and
  startup will no longer fail if they are set, but they are dead weight.
- `APP_INTERNAL_URL` and `APP_VERIFIER_INTERNAL_URL` stay: they must
  include the service base-path (e.g.
  `http://verifier-core.stg.eudistack.local:8080/verifier`), already
  applied via IaC commit `003a114`.
- Local nginx (`eudistack-platform-dev/nginx/default.conf.template`)
  already sets `X-Forwarded-Proto` / `X-Forwarded-Host`, so the runtime
  URL derivation is consistent between local and STG.

## [3.5.3] - 2026-04-24

### Security (EUDI-094 post-cutover — verifier token validation decoupled from APP_VERIFIER_URL)

- **`DualTokenServerAuthenticationConverter`** now also captures the expected verifier base URL from the request origin (`${scheme}://${host}[:port]/verifier`). Under same-origin routing (Atlassian-style) the verifier lives on the same host as the issuer and signs tokens with `iss = ${origin}/verifier`. Passed through a new `DualTokenAuthentication.expectedVerifierBaseUrl` field.
- **`CustomAuthenticationManager.verifyAndParseJwtForIssuer`** gets a new exact-match branch for verifier tokens: when `iss` equals `expectedVerifierBaseUrl`, the token is accepted and the issuer check inside `VerifierService` is skipped (signature and expiration are still validated). `APP_VERIFIER_URL`-based fuzzy match remains as fallback for legacy/internal paths.
- **`VerifierService.verifyTokenSkippingIssuerCheck`** — new overload that validates signature and expiration but trusts the caller's pre-match of `iss`.
- Symptom before fix: login-driven calls to `/issuer/api/v1/me` (and other unified-chain endpoints) returned `401 Unknown token issuer` because `APP_VERIFIER_URL` still pointed to the legacy `login-stg.altia.eudistack.net` while tokens now carry `iss=https://sandbox-stg.eudistack.net/verifier`.

## [3.5.2] - 2026-04-24

### Changed (Issuer no longer owns `public` schema)

- **`V1__Public_schema.sql` eliminado** y directorio `src/main/resources/db/migration/` suprimido. `public.tenant_registry` deja de ser responsabilidad del Issuer; pasa a la plataforma (local: `init-databases.sh`, STG/PROD: `seed-tenants.*.sql`, futuro: microservicio de onboarding de tenants).
- **`TenantSchemaFlywayMigrator`**: eliminados `migratePublicSchema()` y su invocación. El Issuer solo lee `public.tenant_registry` para saber qué schemas `<tenant>_issuer` provisionar; no crea ni migra `public`. El log de cierre ya no menciona `public` (`Flyway multi-schema migration completed: N tenant schemas (suffix '_issuer')`).
- Si `public.tenant_registry` no existe aún al arranque, el Migrator loggea WARN y arranca con 0 tenants (comportamiento previo preservado).

### Migration note

En STG basta con `DROP TABLE public.flyway_schema_history;` antes del deploy de 3.5.2 (la tabla ya no la gestiona nadie y estorba si queda huérfana). `public.tenant_registry` y los schemas `<tenant>_issuer` quedan intactos; ningún dato de runtime se pierde.

## [3.5.1] - 2026-04-24

### Fixed (EUDI-094 post-cutover — final follow-up on 3.4.6/3.4.7)

- **`DualTokenServerAuthenticationConverter`** now captures the public base URL from the `ServerWebExchange` (mirrors `IssuerBaseUrlWebFilter.buildBaseUrl`) and passes it through the new `DualTokenAuthentication.requestBaseUrl` field. `CustomAuthenticationManager` reads the URL directly from the authentication object — no Reactor context indirection. This is what finally works: Spring Security's `AuthenticationWebFilter` runs the `ReactiveAuthenticationManager` in a scope where neither the `contextWrite`-populated `ISSUER_BASE_URL_CONTEXT_KEY` (3.4.6 attempt) nor the `ServerWebExchangeContextFilter` attribute (3.4.7 attempt) are visible. The only argument guaranteed to reach the manager is the `Authentication` built by the converter from the live `ServerWebExchange`.
- `SecurityConfig` wires the base path (`spring.webflux.base-path`) into the converter constructor so the converter can reconstruct the same URL the WebFilter emits for token issuance.

## [3.5.0] - 2026-04-24

### Changed (per-tenant schema naming — `<tenant>_issuer`)

- **`Constants.SCHEMA_SUFFIX = "_issuer"`** — constante nueva que el Issuer concatena al tenant id para resolver el schema físico en PostgreSQL. Evita colisiones del `flyway_schema_history` cuando varios servicios (issuer, verifier, ebw) comparten una misma base de datos.
- **`TenantAwareConnectionFactoryDecorator`** — `SET search_path TO <tenant>_issuer, public` (antes `<tenant>, public`). El `SYSTEM_TENANT` sigue usando solo `public`.
- **`TenantSchemaFlywayMigrator`** — lee el tenant id de `public.tenant_registry.schema_name` y concatena `SCHEMA_SUFFIX` antes de `CREATE SCHEMA IF NOT EXISTS` y `Flyway.configure().defaultSchema(...)`. Método `loadActiveTenantSchemas` renombrado a `loadActiveTenants`.
- **`V1__Public_schema.sql`** — eliminado el `INSERT` seed de `tenant_registry`. El onboarding de tenants no es responsabilidad del Issuer Flyway; pasa a `eudistack-platform-dev/postgres/seed-tenants*.sql` (hoy) y al futuro microservicio de onboarding.
- `tenant_registry.schema_name` sigue guardando el tenant id sin sufijo. Cada servicio concatena su propio sufijo en código.

### Migration note

STG se migró out-of-band con `rename-schemas-service-suffix.stg.sql` en `eudistack-platform-dev`: `ALTER SCHEMA platform|sandbox|dome|kpmg RENAME TO <name>_issuer` dentro de una transacción, sin tocar `tenant_registry`. Los `flyway_schema_history` viajan con el rename, por lo que el siguiente arranque del Issuer no reaplica migraciones `db/tenant`.

## [3.4.7] - 2026-04-24

### Fixed (EUDI-094 post-cutover — follow-up on 3.4.6)

- **`CustomAuthenticationManager`** now derives the public base URL directly from the `ServerWebExchange` (via `ServerWebExchangeContextFilter.EXCHANGE_CONTEXT_ATTRIBUTE`) instead of reading `ISSUER_BASE_URL_CONTEXT_KEY` from the Reactor context. In 3.4.6 the key was never visible: `IssuerBaseUrlWebFilter` writes it with `chain.filter(exchange).contextWrite(...)` which propagates **upstream only**, but Spring Security's `AuthenticationWebFilter` runs the `ReactiveAuthenticationManager` on a downstream branch — the key was still absent. The fallback to `APP_URL`-based fuzzy match kept firing and rejecting the token. Base URL is now built inline (scheme + host + port + `spring.webflux.base-path`) mirroring `IssuerBaseUrlWebFilter.buildBaseUrl`. Tests adapted to inject a `MockServerWebExchange` into the context.

## [3.4.6] - 2026-04-24

### Security (EUDI-094 post-cutover — token issuer validation decoupled from APP_URL) — superseded by 3.4.7

- **`CustomAuthenticationManager.verifyAndParseJwtForIssuer`** — when the request carries a `ISSUER_BASE_URL_CONTEXT_KEY` (populated by `IssuerBaseUrlWebFilter` from `exchange.getRequest().getURI()`), the method accepts the token only when `iss` matches the request public base URL exactly. This is both HAIP-aligned and stricter than the previous fuzzy `baseOriginMatches` against `APP_URL`, which failed after EUDI-094 (tokens issued with `iss=https://sandbox-stg.eudistack.net/issuer` were rejected because `APP_URL` still pointed to the legacy `issuer-stg.api.altia.eudistack.net`).
- **Fallback preserved**: when the Reactor context is absent (internal M2M paths, unit tests), the original `APP_URL`-based fuzzy match still runs. No behavioural change for tests; no invalidation of in-flight tokens.
- Added unit tests: exact-match acceptance bypasses `AppConfig`, and mismatch falls back to the APP_URL path.
- Follow-up: EUDI-017 will drop `APP_URL` entirely (see memory `project_issuer_app_url_deprecation`).

## [3.4.5] - 2026-04-23

### Changed

- **`application.yml`**: `server.forward-headers-strategy` default changed from `none` to `framework`. Every deployed environment (local nginx, AWS ALB+CloudFront) runs the issuer behind a trusted proxy, so the previous default forced each environment to inject `SERVER_FORWARD_HEADERS_STRATEGY=framework` or suffer silent breakage — most visibly, `/issuer/health` returning `401` in STG because Spring Security evaluated the matcher against the raw `/issuer/health` path before the base-path was stripped. Override to `none` only for jar-standalone scenarios (unit tests, direct `java -jar` without proxy). Aligns with the verifier, which already hardcodes `framework`.

## [3.4.4] - 2026-04-23

### Fixed

- **`TenantDomainWebFilter`**: whitelist now covers subpaths of `/health` and `/prometheus` (e.g. `/health/liveness`, `/health/readiness`). Actuator probes that hit the container with a host that does not resolve to a tenant (ALB target-group health check, Docker healthcheck, `curl localhost`) no longer fail with `404 TENANT_NOT_FOUND`.
- **`SmtpHealthIndicator`**: select the `smtps` transport when `mail.smtp.ssl.enable=true` or the port is `465`. The previous hard-coded `"smtp"` transport hung the socket against implicit-TLS endpoints (AWS SES `:465`) until timeout, which tumbled the aggregate `/health` into `DOWN`.
- **`VerifierHealthIndicator`**: probe `/verifier/health` instead of `/.well-known/openid-configuration`. The verifier mounts all endpoints under its own `/verifier` base-path, so the previous URL returned `404` and forced the component to `DOWN` in every environment.
- **`application.yml`**: declare explicit `liveness` and `readiness` health groups restricted to `livenessState` / `readinessState`. External dependencies (`smtp`, `verifier`) remain visible in the aggregate `/health` for observability, but their transient failure no longer takes the pod out of the ALB pool — as long as the ALB target-group probe points at `/issuer/health/liveness` (or `/readiness`).

## [3.4.3] - 2026-04-23

### Fixed

- **`TenantDomainWebFilter`**: strip known environment suffixes (`-stg`, `-dev`, `-pre`) from the tenant identifier before the `tenant_registry` lookup. Non-prod DNS follows the `{tenant}-{env}.eudistack.net` pattern (e.g. `sandbox-stg.eudistack.net`), so the filter previously returned `404 TENANT_NOT_FOUND` when resolving `sandbox-stg` against a registry that only contains `sandbox`. The strip runs after the `TENANT_NAME_PATTERN` validation and covers both the `X-Tenant-Id` header and the host-derived path. Tenant schemas remain environment-agnostic across local/stg/pre/pro.

## [3.4.2] - 2026-04-22

### Fixed

- **Issuer startup on STG**: disabled Spring Boot's auto-configured `flywayInitializer` (`spring.flyway.enabled: false`) in `application.yml`. The auto-config was attempting a JDBC connection without user/password (only `SPRING_FLYWAY_URL` is injected in ECS), causing `SCRAM-based authentication, but no password was provided` and aborting context startup. `TenantSchemaFlywayMigrator` continues to run migrations for `public` + all tenant schemas using R2DBC credentials.

## [3.4.1] - 2026-04-22

### Changed (EUDI-065 — `APP_MAIL_FROM` per-tenant)

- **`EmailServiceImpl`** now resolves the transactional email sender via `TenantConfigService.getStringOrThrow("issuer.mail_from")` inside each public method, so every tenant can send from its own address once SES has it verified. Public `EmailService` API unchanged.
- **`app.mail-from`** removed from `application.yml`; **`APP_MAIL_FROM`** removed from `docker/docker-compose.yml`.
- **Flyway V3 per-tenant migration** (`V3__Seed_mail_from_placeholder.sql`) seeds a `issuer.mail_from` placeholder so existing environments don't fail on `getStringOrThrow` before the real seed runs.
- **`EmailServiceImpl.sendTxCodeNotification`** now logs the original exception before mapping to `EmailCommunicationException` (the previous `onErrorMap` lambda swallowed the cause).

### Tests

- Updated `EmailServiceImplTest` to inject a mocked `TenantConfigService` returning the test mail_from.
- Sibling change in `eudistack-platform-dev`: `seed-tenants[.stg].sql` seeds `issuer.mail_from` for all 4 tenants (`noreply@mail-stg.eudistack.net`).

## [3.4.0] - 2026-04-22

### Changed (EUDI-025 US-09 — QTSP signing 100% per-tenant)

**BREAKING (internal contract):** all QTSP signing paths read configuration exclusively from `tenant_signing_config`; no global fallback. A tenant without a row in that table fails only its own signing operations, isolated from the rest.

- **`SigningRequest` extended** with `remoteSignature: RemoteSignatureDto`. `DelegatingSigningProvider` resolves the tenant's QTSP config via `TenantSigningConfigService.getRemoteSignature()` and injects it into the request before delegating to the concrete CSC provider.
- **`QtspAuthClient`, `QtspSignHashPort` + `QtspSignHashClient`, `QtspIssuerService` + impl, `RemoteSignatureServiceImpl`, `JwsSignHashService` + impl** now take `RemoteSignatureDto` (directly or via `SigningRequest`) instead of reading a global bean. `QtspIssuerService.getCredentialId()` removed — callers use `cfg.credentialId()` directly.
- **`IssuerFactory`** (StatusList) now resolves the tenant's QTSP config from `TenantSigningConfigService` and passes it to `qtspIssuerService.resolveRemoteDetailedIssuer(cfg)`. If the tenant has no signing config, fails fast with `SigningException`.
- **`DelegatingSigningProvider`** throws `SigningException` when `tenant_signing_config` is empty for the current tenant.
- **`TenantSigningConfigService`**: removed `getProvider()` and the global fallback in `getRemoteSignature()`. Returns `Mono.empty()` when the tenant has no row.

### Removed

- **`RuntimeSigningConfig`** bean + **`SigningRuntimeConfigProperties`** + **`RemoteSignatureProperties`** + **`SigningRuntimeConfigController`** + **`SigningConfigPushRequest`** DTO + test.
- **`PUT /internal/signing/config`** and **`GET /internal/signing/provider`** endpoints — per-tenant config is seeded via SQL or (future) a dedicated config management service.
- **`@ConditionalOnProperty(issuer.signing.runtime.enabled)`** from `SigningProviderConfig` — the signing module is always wired.
- **`signing.runtime.*`** and **`signing.remote-signature.*`** blocks from `application.yml`.
- **`SIGNING_RUNTIME_ENABLED`, `SIGNING_RUNTIME_CONTROLLER_ENABLED`, `SIGNING_DEFAULT_PROVIDER`, `SIGNING_REMOTE_*`** env vars from `docker/docker-compose.yml`.
- **`SIGNING_PROVIDERS_PATH`, `SIGNING_CONFIG_PATH`** constants from `EndpointsConstants` + their entries in `SecurityConfig`. Related tests removed from `SecurityConfigTest`.

### Changed (health indicator)

- **`SigningServiceHealthIndicator`** simplified — signing is per-tenant, so the global up/down no longer depends on a shared config. Reports `mode=per-tenant`.

### Tests

- Updated: `DelegatingSigningProviderTest`, `QtspAuthClientTest`, `QtspSignHashClientTest`, `QtspIssuerServiceImplTest`, `RemoteSignatureServiceImplTest`, `CscSignHashSigningProviderTest`, `CscSignDocSigningProviderTest`, `JwsSignHashServiceImplTest`, `SigningProviderConfigTest`, `IssuerFactoryTest`. All 765 tests pass.
- Sibling change in `eudistack-platform-dev`: `seed-tenants[.stg].sql` seeds `tenant_signing_config` for all 4 tenants with mock-qtsp (local and STG both have mock-qtsp reachable).

## [3.3.1] - 2026-04-22

### Removed (compose/env cleanup — no breaking at runtime)

- **Dead config keys** removed from `AppProperties`, `AppConfig`, `IssuerProperties`, `application.yml` and `docker/docker-compose.yml`:
  - `app.issuer-frontend-url` / `APP_ISSUER_FRONTEND_URL` — no runtime consumers (only referenced in `cors-origins.yaml` comments and tests).
  - `app.wallet-url` / `APP_WALLET_URL` / `getWalletFrontendUrl()` — replaced by `tenant_config.issuer.wallet_url` (read via `TenantConfigService.getStringOrThrow`).
  - `app.knowledge-base.*` / `APP_KNOWLEDGE_BASE_*` + record `AppProperties.KnowledgeBase` — never consumed by the backend (the MFE reads `theme.json#content.knowledgeBaseUrl` per tenant).
  - `APP_CONFIG_SOURCE` — never read (was declared only in docker-compose).
  - `ISSUER_IDENTITY_JWT_CREDENTIAL` — already documented as dead code.

### Changed (EUDI-065 Fase 8 — per-tenant wallet URL enforcement)

- **`CredentialOfferServiceImpl.buildCredentialOfferUri`** now resolves `issuer.wallet_url` per-tenant via `tenantConfigService.getStringOrThrow` (no global fallback). The method signature returns `Mono<String>` for the email channel — required to chain the async config lookup. Matches the pattern already applied to `admin_organization_id` in 3.3.0.

## [3.3.0] - 2026-04-21

### Added (EUDI-065 Fase 8 / EUDI-025 US-08)

- **`GET /api/v1/me`** (`MeController` + `MeResponse` DTO). Resuelve el rol del caller contra el tenant actual usando `AccessTokenService.getAuthorizationContext` y lo expone al frontend. Registrado en `SecurityConfig.unifiedFilterChain` como endpoint autenticado. Unit tests: `MeControllerTest` (happy path TenantAdmin en KPMG, SysAdmin read-only en platform).
- **`TenantConfigService.getStringOrThrow(key)`** + **`TenantConfigMissingException`** para claves requeridas por tenant. Si la clave no está seeded, falla solo el tenant afectado (los demás siguen operativos).
- **`TenantDomainWebFilter`** bypass para `/health` y `/prometheus` (evita warnings "Tenant '127' not found" de probes que pegan al IP del contenedor).

### Changed (breaking — internal)

- **`admin_organization_id` sin fallback global.** Eliminados `AppProperties.adminOrganizationId`, `AppConfig.getAdminOrganizationId()`, `IssuerProperties.getAdminOrganizationId()` y la línea `admin-organization-id: ${APP_ADMIN_ORGANIZATION_ID:...}` de `application.yml`. `APP_ADMIN_ORGANIZATION_ID` eliminada también del docker-compose del repo. `AccessTokenServiceImpl.resolveRole` y `PolicyContextFactory.resolveTenantAdmin` ahora usan `getStringOrThrow`. Rationale: el fallback enmascaraba tenants sin seed (p.ej. KPMG con `VATES-A78446333`). Tests afectados (`PolicyContextFactoryTest`, `AccessTokenServiceImplTest`, `AppConfigTest`, `IssuanceServiceImplTest`, `IssuancePdpServiceImplIntegrationTest`) actualizados para mockear `getStringOrThrow`.
- **`V1__Tenant_schema.sql`** ya no inserta `admin_organization_id = VATES-A15456585`. Cada tenant lo recibe per-tenant desde `seed-tenants[.stg].sql` (platform/sandbox/dome → Altia; kpmg → `VATES-A78446333`).
- **`V1__Public_schema.sql`** — display_name de `sandbox` → `"EUDIStack Sandbox"`.
- **Bootstrap API: contrato unificado con `X-Tenant-Id`.** El campo `tenant` del body `BootstrapRequest` se elimina; el tenant pasa por header (mismo convenio que el resto de la API). `TenantDomainWebFilter` ya no bypasea `/api/v1/bootstrap` — valida tenant y escribe el Reactor context. `BootstrapController` lee del context y ya no depende de `TenantRegistryService` (delega validación al filter). `BootstrapControllerTest` reescrito (4 tests); `TenantDomainWebFilterTest` incluye casos bootstrap con `X-Tenant-Id` válido/malformado.

### Migration

- Ejecutar `make reset && make up && make seed-tenants && make seed-verify` en local. El checksum mismatch de Flyway por editar `V1` requiere reset de volúmenes (aceptable antes del primer despliegue AWS).
- Scripts `seed-local-sd.py`, `seed-local-w3c.py`, `seed-local-sd-aws-stg.py`, `seed-ovh.py` actualizados para enviar `X-Tenant-Id` header y omitir el campo `tenant` del body.

## [3.2.2] - 2026-04-21

### Changed (EUDISTACK-166 / EUDI-064: unify tenant header name)

- **Breaking for internal callers.** Renamed the multi-tenancy header from `X-Tenant-Domain` to `X-Tenant-Id`.
  - `Constants.TENANT_DOMAIN_HEADER` → `Constants.TENANT_ID_HEADER` (value `"X-Tenant-Id"`).
  - `TenantDomainWebFilter` now reads `X-Tenant-Id` as the sole tenant header (Host header remains the fallback).
  - `RequireTenantMatchRule` error message and Javadoc updated.
  - Rationale: align with EUDI-064 US-01 (API Gateway route), prepare for AWS internal DNS going tenant-agnostic (Cloud Map namespace `{env}.eudistack.local`), and match the standard API Gateway convention. Decision taken with infra on 2026-04-21.
  - Callers that set the header explicitly (e.g. local dev via nginx, service-to-service clients) must update to `X-Tenant-Id`. No behaviour change when the tenant is resolved from the Host header.

## [3.2.1] - 2026-04-21

### Fixed (EUDI-065: cross-tenant TenantAdmin bypass)

- **`PolicyContextFactory.resolveTenantAdmin`** now validates that an `Onboarding/Execute` power's `domain` matches the current `tenantDomain` (case-insensitive). Previously the check only compared `function` + `action`, so a KPMG-issued credential (power domain = KPMG) was promoted to TenantAdmin when logging in on the DOME tenant, granting full Credential Manager access cross-tenant. Fixes the behaviour described in EUDI-065 §1.2 that was not enforced in the login PDP. Added unit tests covering the KPMG→DOME rejection and the case-insensitive accept.

## [3.2.0] - 2026-04-21

### Changed (EUDI-065: Unified LEAR issuance rule)

- **`RequireLearCredentialIssuanceRule`** replaces the OR-combined
  `RequireSignerIssuanceRule` + `RequireMandatorDelegationRule`. A single
  rule now covers `LEARCredentialEmployee` and `LEARCredentialMachine`
  issuance with three clauses: power base (`Onboarding/Execute`),
  escalation prevention (payload cannot delegate `Onboarding/Execute` nor
  `Certification/Attest`), and org scope (same-org or on-behalf — the
  latter only for TenantAdmin in `multi_org` tenants). SysAdmin keeps the
  full bypass.
- **`ProductOffering` removed as issuance gate.** It remains a valid
  delegable power that can appear in emitted credentials. The
  `delegation_function` field in `issuance_policy` is no longer read.
- **`PolicyContext.tenantType`** added (`simple` | `multi_org` |
  `platform`); `TenantRegistryService.getTenantType()` resolves it from
  `public.tenant_registry`.
- **`IssuancePdpServiceImpl`** dispatcher simplified: each profile now
  declares exactly one rule name. `PolicyEnforcer` OR-combination is no
  longer used for issuance.

See **ADR-002** (`docs/_shared/architecture/adr/adr-002-pdp-issuance-rules.md`
in `eudistack-platform-dev`) for rationale and full rule semantics.

### Removed (EUDI-065)

- `RequireSignerIssuanceRule` + its test — semantics folded into the
  unified rule with SysAdmin bypass.
- `RequireMandatorDelegationRule` — superseded by the org-scope clause
  of the unified rule.

## [3.1.0] - 2026-04-20

### Changed (EUDI-064: bootstrap is now cross-tenant)

- `POST /api/v1/bootstrap` requires a top-level `tenant` field in the
  request body. The bootstrap flow is administrative and
  cross-tenant: the caller declares the destination tenant explicitly
  instead of relying on hostname or `X-Tenant-Domain` header.
  `TenantDomainWebFilter` now bypasses `/api/v1/bootstrap`. Breaking
  change for direct callers; all in-tree scripts are updated in the
  `eudistack-platform-dev` repo in a sibling commit.

### Added (EUDI-065: Three-role authorization model)

- **`UserRole` enum and `AuthorizationContext` record** replacing `OrgContext` with explicit role (SYSADMIN, TENANT_ADMIN, LEAR) and `readOnly` flag.
- **SysAdmin detection via power** `organization/EUDISTACK/System/Administration` (no longer via `orgId == ADMIN_ORGANIZATION_ID`).
- **Platform tenant read-only view** — SysAdmin operating from `platform` tenant sees cross-tenant issuances with `tenant` field in DTO but cannot create/revoke/withdraw.
- **SysAdmin ↔ TenantAdmin equivalence** outside `platform` — from any other tenant, SysAdmin has same permissions as TenantAdmin (can write).
- **TenantAdmin role** — `organizationId == tenant.admin_organization_id` + domain power. Sees all issuances of the tenant, can create "on behalf", withdraw, revoke.
- **`admin_organization_id` per-tenant** in `tenant_config` table (seeded via Flyway V1).
- **`RequireOrganizationRule` bypass for TenantAdmin** — in addition to SysAdmin.
- **Withdraw authorization** — `canWrite()` check for platform tenant; ownership check for LEAR (only own org).
- **Flyway migration consolidation** — V1+V2+V3 merged into single `V1__Tenant_schema.sql` with `admin_organization_id` seed.

### Fixed (EUDI-064: AWS deployment readiness)

- **`TenantDomainWebFilter` hostname fallback** — When `X-Tenant-Domain` header is absent (AWS CloudFront + ALB path, no nginx to inject it), the tenant is now extracted from the first subdomain segment of the request host (e.g. `kpmg.eudistack.net` → `kpmg`). Header wins when both are present. Malformed identifiers return 400; unknown tenants continue to return 404; requests without a usable host still pass through for healthchecks. `RequireTenantMatchRule` error message updated accordingly.
- **`spring.webflux.base-path` re-enabled** (default `/issuer`, env `APP_CONTEXT_PATH`). Spring now mounts all WebFlux handlers under `/issuer` and `IssuerBaseUrlWebFilter` reads the same property to build public URLs — single source of truth. The previous R2DBC context-propagation regression is no longer reproducible; `reactor.context-propagation: auto` is sufficient. Unblocks AWS ALB + CloudFront deployments that do not inject `X-Forwarded-Prefix` and also removes the dependency on nginx prefix-strip in local dev.
- **MDC propagation across Reactor operators** — `tenantDomain` is now bridged from the Reactor subscriber context to SLF4J MDC via `Hooks.enableAutomaticContextPropagation()` plus a `ThreadLocalAccessor` registered in `MdcContextConfig`. The logback pattern `%X{tenantDomain:-}` now renders the tenant on every log line inside a reactive chain.

### Fixed (EUDI-064: Multi-tenant URL resolution)

- **`IssuerBaseUrlWebFilter`** reads context path from `ForwardedHeaderTransformer` instead of `X-Forwarded-Prefix` header (Spring WebFlux strips forwarded headers after processing).
- **`ParController` / `TokenController`** use `pathWithinApplication()` to avoid double `/issuer/issuer/` prefix in DPoP `htu` validation.

### Deprecated

- **`ADMIN_ORGANIZATION_ID` global env var** — Replaced by `tenant_config.admin_organization_id` per-tenant. Kept as fallback during migration.

### Changed

- **EUDI-013:** Migrate W3C credential JWT encoding to VCDM v2.0 (VC-JOSE-COSE)
  - Remove `vc` wrapper from JWT payload — credential properties are now root JWT claims
  - Set JOSE header `typ: vc+jwt` for W3C credentials and BitstringStatusListCredential
  - Remove duplicate JWT registered claims (`jti`, `sub`, `nbf`) from W3C credential payload
  - Rename credential_configuration_id: `learcredential.employee.w3c.1` → `.w3c.4`, `learcredential.machine.w3c.1` → `.w3c.3`
- **Actuator config migrated to Spring Boot 3.5 `access` API** — Replace deprecated `enabled-by-default: false` / `enabled: true` with `access: none` / `access: unrestricted`. No behavioral change.
- **IssuerFactory always remote** — Issuer identity is now always resolved from the QTSP via `credentials/info`, removing dependency on local certificate. (EUDI-023)
- **Credential offer email copy updated** — Update credential offer email copy in English and Spanish, remove the footer, and add a helper message above the wallet button.
- **Credential Offer Delivery**: Refactored the `CredentialOfferService` to support nested URL structures for the email delivery channel.
- **URL Encoding**: Implemented double URL encoding for the `credential_offer_uri` parameter to ensure that deep links are correctly preserved through the Wallet's authentication guards.
- **Protocol Standardization**: Updated the query parameter name from `credential_ofer_uri` to the OIDC standard `credential_offer_uri`.

### Added

- **Per-tenant CORS origins registry** — CORS allowed origins are now loaded from an external `cors-origins.yaml` file (configurable via `APP_CORS_ORIGINS_PATH`) and merged with the base origins (`APP_ISSUER_FRONTEND_URL`, `APP_WALLET_URL`). Supports multi-tenant deployments where each tenant has distinct frontend domains.
- **QTSP remote signing as default** — Default signing provider is now `altia-mock-qtsp` at `https://mock-qtsp.altia.fikua.com` via CSC API v2. Configuration loaded from `signing.remote-signature.*` in `application.yml` with env var overrides (`SIGNING_REMOTE_*`). (EUDI-023)
- **`signingOperation` config per QTSP** — Each QTSP declares whether it uses `sign-hash` or `sign-doc`. DelegatingSigningProvider routes by this field. No implicit fallbacks. (EUDI-023)
- **`RemoteSignatureProperties` / `SigningRuntimeConfigProperties`** — New `@ConfigurationProperties` records for default QTSP config from YAML. (EUDI-023)
- **Email notification on consent timeout** — Send an email notification when user consent times out during issuance.
- **SD-JWT mandate wrapper with nested disclosures** — SD-JWT credentials emit mandatee/mandator/power inside a `mandate` wrapper with `_sd` digests at the nested level. (EUDI-012)
- **RSA algorithm support in JAdES header** — RS256/384/512 and PS256 OIDs mapped for QTSPs with RSA certificates. (EUDI-023)

### Fixed

- **Signing algorithm hardcoded to ES256** — `JwsSignHashServiceImpl` now receives the signing algorithm OID from the QTSP certificate instead of hardcoding ES256. Fixes Status List Credentials signed with RSA certificates.
- **SD-JWT email delivery NPE** — Organization extraction for email notifications used hardcoded path `credential.get("mandator")` which doesn't exist in SD-JWT structure. Now reads `policy_extraction.mandator_path` from the credential profile dynamically.
- **Email error logging** — Added `doOnError` logging in `CredentialOfferServiceImpl` to surface the root cause of email failures instead of swallowing exceptions.
- **W3C issuer.id removed during credential build** — `GenericCredentialBuilder` was stripping the `id` field from the issuer object, causing Verifier schema validation failure (`required property 'id' not found`).
- **DPoP htu mismatch behind ALB** — PAR and Token controllers now derive the DPoP `htu` URI from the `IssuerBaseUrlWebFilter` context (which resolves `https://` correctly) instead of `exchange.getRequest().getURI()` (which returns `http://` behind an ALB that terminates TLS).

### Removed

- **Unused dependencies removed** — The following dependencies were removed from `build.gradle` as they are no longer needed:
  - `com.fasterxml.jackson.core:jackson-databind`
  - `com.fasterxml.jackson.datatype:jackson-datatype-jsr310`
  - `com.fasterxml.jackson.dataformat:jackson-dataformat-yaml:2.17.2`
  - `io.micrometer:context-propagation`
  - `org.mockito:mockito-inline:5.2.0` (test)
  - `com.squareup.okhttp3:mockwebserver:4.12.0` (test)

- **`ISSUER_IDENTITY_JWT_CREDENTIAL` property** — Dead code. LEARCredentialMachine JWT for trust framework registration is no longer consumed. Identity is now managed via `privateKey` + `didKey` + X.509 certificate.
- **`InMemorySigningProvider`** — Local certificate-based signing removed. All signing is now via remote QTSP. (EUDI-023)
- **`DefaultSignerConfig` / `SignerConfig`** — Signer identity extracted from local cert no longer needed. (EUDI-023)
- **DSS legacy flow** — `getSignedDocumentDSS`, `signPath`, `type="server"`, `SIGNATURE_REMOTE_TYPE_SERVER` removed. (EUDI-023)
- **`SIGNING_CERTIFICATE_CERT_PATH` / `SIGNING_CERTIFICATE_KEY_PATH`** — Local certificate env vars removed. Use `SIGNING_REMOTE_*` instead. (EUDI-023)

## [3.0.0] - 2026-03-24

### Added

- **Dynamic URL resolution for multi-tenant deployment** — `IssuerBaseUrlWebFilter` extracts the public base URL from `X-Forwarded-*` headers and stores it in Reactor context. Metadata, credential offers, status list URLs, and token endpoints now derive URLs from the request instead of static `APP_URL`. Enables true multi-tenant with per-tenant subdomains. (EUDI-017)
- **ADOT Java Agent for CloudWatch X-Ray tracing** — Dockerfile includes AWS OpenTelemetry agent, activated via `JAVA_TOOL_OPTIONS`.
- **Reusable bootstrap token** — Bootstrap token can be reused for demo integrations instead of being single-use.
- **Dependabot config and PR template** — Automated dependency updates and standardized PR format.

### Fixed

- **Tenant validation uses `tenant` claim instead of `organizationIdentifier`** — `RequireTenantMatchRule` now compares the `tenant` claim (injected by the Verifier from OIDC client config) against the `X-Tenant-Domain` header (injected by nginx). Previously compared `mandator.organizationIdentifier`, conflating tenant and organization. B2B2C model: tenant groups organizations, organization groups users. `PolicyContext` gains `tokenTenant` field; `PolicyContextFactory` extracts the `tenant` claim. (EUDI-017)
- **Token issuer check order in `CustomAuthenticationManager`** — Check own issuer before verifier (`isIssuerBackendIssuer` before `isVerifierIssuer`) to avoid false match when both share the same base origin (subdomain routing on same port).
- **WIA PoP aud validation** — Resolves audience dynamically from `X-Forwarded-Host` instead of static `APP_URL`. (EUDI-017)
- **`RateLimitFilter` NPE with `ForwardedHeaderTransformer`** — Handle `getAddress() == null` on unresolved `InetSocketAddress` created by Spring's `ForwardedHeaderTransformer`. Uses `getHostString()` as fallback.

### Changed

- Refactor email templates: replace 6 per-language HTML files with 3 unified Thymeleaf i18n templates using locale-based resolution.
- Modernize email template design with consistent table-based layout, inline styles, and unified color scheme.
- Update EmailServiceImpl to use locale-aware Thymeleaf context instead of language-suffix template names.
- Clean up messages.properties: remove orphaned keys and add new i18n keys for all email templates.
- Restricted CORS allowed origins to prevent unauthorized cross-origin requests (SEC-001).
- Refactored CorsConfig to use AppConfig for dynamic origin loading.

## [v2.2.21](https://github.com/in2workspace/in2-issuer-api/releases/tag/v2.2.21)
### Added
- Add handling for missing exceptions in "GlobalExceptionHandler".
- Add tests for the new exception handling.

## [v2.2.20](https://github.com/in2workspace/in2-issuer-api/releases/tag/v2.2.20)
### Added
- Add support for sign hash implementation.
- Add configuration signing endpoint.

## [v2.2.19](https://github.com/in2workspace/in2-issuer-api/releases/tag/v2.2.19)
### Added
- Add support for sign hash implementation.
- Add configuration signing endpoint.

## [v2.2.18](https://github.com/in2workspace/in2-issuer-api/releases/tag/v2.2.18)
### Changed
- Add cnf to the credential.
- Add CORS public permissions for vci issuances paths.

## [v2.2.17](https://github.com/in2workspace/in2-issuer-api/releases/tag/v2.2.17)
### Added
- Add support for multiple signing keys in the SPI implementation.
- Add configuration properties to specify the signing key alias and credentials.

## [v2.2.16](https://github.com/in2workspace/in2-issuer-api/releases/tag/v2.2.16)
### Added
- SPI interface for credential signing.
- Baseline SPI implementation for local and remote signing.

### Changed
- Refactoring of the signing logic to utilize the SPI


## [v2.2.15](https://github.com/in2workspace/in2-issuer-api/releases/tag/v2.2.15)
### Changed
- Updated Java and Spring Boot version.

## [v2.2.14](https://github.com/in2workspace/in2-issuer-api/releases/tag/v2.2.14)
### Changed
- Updated project-name.

## [v2.2.13](https://github.com/in2workspace/in2-issuer-api/releases/tag/v2.2.13)
### Changed
- Create bitstring-encoded lists using MSB-first ordering.

## [v2.2.12](https://github.com/in2workspace/in2-issuer-api/releases/tag/v2.2.12)
### Changed
- Update Failure case in Notification Endpoint.

## [v2.2.10](https://github.com/in2workspace/in2-issuer-api/releases/tag/v2.2.10)
### Fixed
- Don't send mail when Deferred Credential fails.

## [v2.2.9](https://github.com/in2workspace/in2-issuer-api/releases/tag/v2.2.9)
### Added
- Notification Endpoint implemented

## [v2.2.8](https://github.com/in2workspace/in2-issuer-api/releases/tag/v2.2.8)
### Changed
- Update refresh token.
- Update deferred credential flow.

## [v2.2.7](https://github.com/in2workspace/in2-issuer-api/releases/tag/v2.2.7)
### Added
- Cryptographic Binding implemented

## [v2.2.6](https://github.com/in2workspace/in2-issuer-api/releases/tag/v2.2.6)
### Changed
- Set vault's secret mounts as environment variable.
- Remove 'actuator/' path from health and prometheus base path.

## [v2.2.5](https://github.com/in2workspace/in2-issuer-api/releases/tag/v2.2.5)
### Fixed
- LEARCredentials mandator validation by OrgId.

## [v2.2.4](https://github.com/in2workspace/in2-issuer-api/releases/tag/v2.2.4)
### Added
- LEARCredentialMachine async signature.

## [v2.2.3](https://github.com/in2workspace/in2-issuer-api/releases/tag/v2.2.3)
### Fixed
- Prevent retrying the signature process when the credential procedure is not in PEND_SIGNATURE status.

## [v2.2.2](https://github.com/in2workspace/in2-issuer-api/releases/tag/v2.2.2)
### Changed
- Add org ID validation for notification and async signature flows.

## [v2.2.1](https://github.com/in2workspace/in2-issuer-api/releases/tag/v2.2.1)
### Added
- Add environment variable `sys-admin`, use it instead of constant DEFAULT_ORGANIZATION_NAME, which was used in email templates.

## [v2.2.0](https://github.com/in2workspace/in2-issuer-api/releases/tag/v2.2.0)
### Added
- Make admin organization identifier configurable (add adminOrganizationId env variable).
- When fetching procedures, if the authenticated user is an admin, fetch across all organizations.
- When fetching a procedure, if the authenticated user is an admin, don't restrict by organization.
- Enable R2DBC auditing to auto-populate `created_at`, `updated_at`, `created_by`, and `updated_by`.
- Resolve auditing principal from the JWT access token (prefer ID token when available).

### Changed
- For Employee and Machine credentials, set the `organization_identifier` field with the mandator email.
- `updated_at` in `CredentialProcedure` and related entities is now managed automatically by Spring Data (no manual updates).
- `subject_email` in `CredentialProcedure` and related entities has been renamed to `email`.
- In "activate credential" email Spanish template, replace "Estimado/a ," by "Hola,"

### Fixed
- Change deprecated build image openjdk:17-alpine by eclipse-temurin:17-jdk-alpine
- Send signature failure emails to the authenticated requester’s email, not the credential mandator’s updated email.

### Removed
- Sign controller (unused).

## [v2.1.1](https://github.com/in2workspace/in2-issuer-api/releases/tag/v2.1.1)
### Added
- Get default language from configuration, use it to translate messages (emails, PIN description).

## [v2.1.0](https://github.com/in2workspace/in2-issuer-api/releases/tag/v2.1.0)
### Changed
- If LEARCredentialMachine issuance presubmitted data contains credential_owner_email, use it as owner email.
- Don't include name in emails.

### Fixed
- When sending Label Credential to VC URI, send it encoded.

## [v2.0.0](https://github.com/in2workspace/in2-issuer-api/releases/tag/v2.0.0)
### Added
- Label credential issuance.
- LEARCredentialMachine issuance.
- Sign access request.
- Revocation endpoint.
- Revoke and expired credential notification.
- Handle error when sending PIN and when serializing credential.
- Handle errors in security chains flow.

### Changed
- Adapt endpoints to oid4vci.
- Refactor SecurityConfig credential issuer filters.
- Standardize error handling to RFC 7807 across all endpoints.
- Move GlobalExceptionHandler to shared module and add specific ControllerAdvice for each domain.
- Remove unused exceptions.



## [v1.7.0](https://github.com/in2workspace/in2-issuer-api/releases/tag/v1.7.0)
### Added
- Added remote signature configuration.

## [v1.6.9](https://github.com/in2workspace/in2-issuer-api/releases/tag/v1.6.9)
### Fixed
- Store Verifiable certification metadata after issuance
- Send Verifiable certification to responseUri after remote signature
- Modify the message sent after successful remote signature; adapt it to Verifiable Certification

## [v1.6.8](https://github.com/in2workspace/in2-issuer-api/releases/tag/v1.6.8)
### Fixed
- Error on credential request contract.

## [v1.6.7](https://github.com/in2workspace/in2-issuer-api/releases/tag/v1.6.7)
### Fixed
- When updating transaction code, delete previous one

## [v1.6.6](https://github.com/in2workspace/in2-issuer-api/releases/tag/v1.6.6)
### Fixed
- OID4VCI cors configuration.

## [v1.6.5](https://github.com/in2workspace/in2-issuer-api/releases/tag/v1.6.5)
### Fixed
- Refactor configs.

## [v1.6.4](https://github.com/in2workspace/in2-issuer-api/releases/tag/v1.6.4)
### Feature
- Migrate from Keycloak extension.

## [v1.6.3](https://github.com/in2workspace/in2-issuer-api/releases/tag/v1.6.3)
### Fixed
- Problem with public cors configuration.

## [v1.6.2](https://github.com/in2workspace/in2-issuer-api/releases/tag/v1.6.2)
### Fixed
- Separate internal and external issuing endpoints to be able to apply different authentication filters.
- Use M2M token when issuing Verifiable Certifications.

## [v1.6.1](https://github.com/in2workspace/in2-issuer-api/releases/tag/v1.6.1)
### Fixed
- Handle error during mail sending on the credential offer.

## [v1.6.0](https://github.com/in2workspace/in2-issuer-api/releases/tag/v1.6.0)
### Changed
- Added role claim and validations.
- Modified authenticator to allow access exclusively with the "LEAR" role, returning a 401 error for any other role.

## [v1.5.2](https://github.com/in2workspace/in2-issuer-api/releases/tag/v1.5.2)
### Fixed
- Fixed parsing learCredentialEmployee

## [v1.5.1](https://github.com/in2workspace/in2-issuer-api/releases/tag/v1.5.1)
### Fixed
- Fixed parsing certificates

## [v1.5.0](https://github.com/in2workspace/in2-issuer-api/releases/tag/v1.5.0)
### Added
- Added support to sign the credential with an external service.
- Now issuer is created with data from the external service.
- Error handling for the external service flows.
- Added controller to handle manual signature after failed attempts.

## [v1.4.3](https://github.com/in2workspace/in2-issuer-api/releases/tag/v1.4.3)
### Fixed
- Solve error on schema importation for flyway migration.

## [v1.4.1](https://github.com/in2workspace/in2-issuer-api/releases/tag/v1.4.1)
### Fixed
- Solve error during credential serialization.

## [v1.4.0](https://github.com/in2workspace/in2-issuer-api/releases/tag/v1.4.0)
### Added
- Compatibility with LEARCredentialMachine to issue LEARCredentialEmployee.

## [v1.3.0](https://github.com/in2workspace/in2-issuer-api/releases/tag/v1.3.0)
### Changed
- The issuer now issues only LearCredentialEmployee v2.

## [v1.2.5](https://github.com/in2workspace/in2-issuer-api/releases/tag/v1.2.5)
### Changed
- Changing environment variable for wallet knowledge redirection to email.
- Changed email template implementation for better compatibility.

## [v1.2.4](https://github.com/in2workspace/in2-issuer-api/releases/tag/v1.2.4)
### Changed
- Fix a problem with a cors endpoint.

## [v1.2.3](https://github.com/in2workspace/in2-issuer-api/releases/tag/v1.2.3)
### Added
- Add cors configuration for externals clients on the issuance endpoint.

### Changed
- Change email template styles, improve compatibility accross different email providers (e.g., Gmail)


## [v1.2.2](https://github.com/in2workspace/in2-issuer-api/releases/tag/v1.2.2)
### Added
- Add scheduled task to set EXPIRED status to credentials that have expired.

## [v1.2.1](https://github.com/in2workspace/in2-issuer-api/releases/tag/v1.2.1)
### Added
- Add support for requesting a fresh QR code if the previous one has expired or was an error during the proccess of

## [v1.2.0](https://github.com/in2workspace/in2-issuer-api/releases/tag/v1.2.0)
### Added
- Validation of authentication for issuance against the verifier.
- Verifiable Certifications issuance and sending to response_uri.
### Changed
- List credentials in order from newest to oldest.

## [v1.1.3](https://github.com/in2workspace/in2-issuer-api/releases/tag/v1.1.3)
### Changed
- Change the Credential Offer email template

## [v1.1.2](https://github.com/in2workspace/in2-issuer-api/releases/tag/v1.1.2)
### Changed
- Change the order of the received email from the pin during the issuance of a credential.

## [v1.1.1](https://github.com/in2workspace/in2-issuer-api/releases/tag/v1.1.1)
### Fixed
- Fixed LEARCredentialEmployee data model. Implement W3C DATA model v2.0 (validFrom, validUntil). 

## v1.1.0
### Added
- LEARCredentialEmployee issuance in a synchronous way.
- DOME Trust Framework integration to register issuers and participants.
### Changed
- Issuances API to support various issuance types.

